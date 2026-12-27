// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model about sessions, played on the core in an order the test chooses: a
//! session that runs out and the new one after it, a group member that restarts and is given the
//! host's messages in another order than they were sent, and a host that answers the session of a
//! device its group state does not name. `tests/model.toml` names the runs each test plays; the
//! oracle checks the model's properties after every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, bootstrap_captured, holds_pipe_with, steps_since, supported_suites, took_step,
};
use cpb_conformance::group::{
    Member, event_kinds, group_with_members, hosted_group, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{deliver_holding, required, step_until_new_session};
use cpb_conformance::runs::{
    RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, transfer_goes_through, transfers_taken,
};
use cpb_conformance::states::{discard_claim, discards, discards_naming, message_kind};
use cpb_conformance::{Claim, Failure, Strength, check, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5345_5353_494f_4e53;
/// One group member.
const ONE_MEMBER: usize = 1;
/// The session lifetime the device whose session runs out sets, in seconds: short, so that the run
/// is short.
const SHORT_SESSION_LIFETIME: u32 = 60;

/// The device of the group member or the host whose session runs out, and the run of the model.
#[derive(Clone, Copy)]
enum RunsOut {
    Member,
    Host,
}

/// The session of a group member, then of the host, runs out: the device begins a new session, the
/// member takes a certificate packet for it, and a transfer goes through again, from the member to the
/// host (run `member_sends_again_after_its_session_lifetime_expired`) and from the host to the member
/// (run `host_goes_on_after_its_session_lifetime_expired`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_session_that_runs_out_is_followed_by_one_that_sends_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_sessions.rs::a_session_that_runs_out_is_followed_by_one_that_sends_again";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    for runs_out in [RunsOut::Member, RunsOut::Host] {
        let (device, section) = match runs_out {
            RunsOut::Member => (
                member.device,
                "models/bus/bus_traces.pyv.part, run member_sends_again_after_its_session_lifetime_expired",
            ),
            RunsOut::Host => (
                group.host.device,
                "models/bus/bus_traces.pyv.part, run host_goes_on_after_its_session_lifetime_expired",
            ),
        };
        let call = world.set_session_lifetime(device, SHORT_SESSION_LIFETIME)?;
        step_ok(&world, TEST, "api.md 3.1, format 7.1", call)?;
        let begun = step_until_new_session(&mut world, device)?;
        settle_network(&mut world, TEST)?;
        let ready = state_of(&mut world, member.device)?.ready;
        step(
            &world,
            TEST,
            "format 7.1, 9.6",
            "the session runs out and the device begins a new one; the group member then holds a group state \
             certificate in its session",
            &format!("new session: {}; member ready {ready}", begun.is_some()),
            begun.is_some() && ready,
        )?;
        match runs_out {
            RunsOut::Member => transfer_goes_through(&mut world, TEST, section, &member, &group.host)?,
            RunsOut::Host => transfer_goes_through(&mut world, TEST, section, &group.host, &member)?,
        }
    }
    Ok(())
}

/// Whether a message is a packet (format 9.4), not an announcement.
fn is_packet(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
}

/// How a group member comes to a session in which it has taken no group state certificate yet.
#[derive(Clone, Copy, Debug)]
enum NewSession {
    /// Its session lifetime runs out.
    LifetimeEnded,
    /// Its power fails, and it starts again from its records.
    PowerCameBack,
}

/// The group member begins a new session, and the two exchange their announcements; every packet of the host to it
/// is held and given back, so that it has taken no group state certificate in the session.
fn begins_a_session_without_a_certificate(
    world: &mut World,
    test: &str,
    member: &Member,
    host: usize,
    how: NewSession,
) -> Result<Vec<Envelope>, Failure> {
    let before = state_of(world, member.device)?.boot_count;
    match how {
        NewSession::LifetimeEnded => {
            let call = world.set_session_lifetime(member.device, SHORT_SESSION_LIFETIME)?;
            step_ok(world, test, "api.md 3.1, format 7.1", call)?;
            let _ = step_until_new_session(world, member.device)?;
        }
        NewSession::PowerCameBack => {
            world.lose_power(member.device)?;
            let call = world.start_device(member.device, Start::default())?;
            step_ok(world, test, "api.md 3.1", call)?;
        }
    }
    let from_host = Participant::Device(host);
    let packets = deliver_holding(world, |envelope| envelope.from == from_host && is_packet(envelope))?;
    let state = state_of(world, member.device)?;
    step(
        world,
        test,
        "format 7.1, 7.5, 9.6",
        "the group member begins a new session and the host sends it a certificate packet, without which it is not ready",
        &format!(
            "{how:?}: boot count {before} then {}; ready {}; {} packets of the host held",
            state.boot_count,
            state.ready,
            packets.len()
        ),
        state.boot_count > before && !state.ready && !packets.is_empty(),
    )?;
    Ok(packets)
}

/// The host suspends a group member, which takes the certificate. In the new session it begins once its session
/// lifetime runs out, before it takes a certificate in it, that suspension still holds it back, from the host
/// too: it opens no transfer. After a power failure, of which only the number and the hash of the certificate are
/// left (format 6.7), it is held back or the host takes nothing of what it sends. With the certificate packet of
/// the session it is suspended as before, and sends again once the host ends the suspension.
///
/// Requirement: F-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_suspended_member_stays_so_in_a_new_session_before_its_certificate() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_sessions.rs::a_suspended_member_stays_so_in_a_new_session_before_its_certificate";
    for how in [NewSession::LifetimeEnded, NewSession::PowerCameBack] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
        let member = member_at(&group, 0)?;
        let host = group.host.device;
        let call = world.suspend_member(host, &member.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        let packets = begins_a_session_without_a_certificate(&mut world, TEST, &member, host, how)?;
        let mark = world.mark();
        let (opened, _) = open_run_transfer(&mut world, &member, &group.host, RUN_TRANSFER_LENGTH)?;
        let _ = deliver_holding(&mut world, |envelope| envelope.from == Participant::Device(host))?;
        let (taken, _) = transfers_taken(&world, host, mark, &member.reference);
        let held_back = opened == cpb_status::CPB_STATUS_SUSPENDED;
        let (expected, is_right) = match how {
            NewSession::LifetimeEnded => (
                "a group member whose certificate suspends it opens no transfer to the host in its next session \
                 before it takes a certificate in it: CPB_STATUS_SUSPENDED, and the host opens none",
                held_back,
            ),
            NewSession::PowerCameBack => (
                "a suspended group member that starts again opens no transfer to the host before it takes a \
                 certificate: CPB_STATUS_SUSPENDED, or the host discards its setup packet",
                held_back || opened == cpb_status::CPB_STATUS_OK,
            ),
        };
        let claim = required(TEST, &["F-026"], "goal 9; format 6.7, 9.5; api.md 4", expected);
        let observed = format!("{how:?}: open {opened:?}; the host took {taken:?}");
        check(&world, claim, &observed, is_right && taken.is_empty())?;

        for packet in &packets {
            world.deliver_to(packet, Participant::Device(member.device))?;
        }
        settle_network(&mut world, TEST)?;
        let ready = state_of(&mut world, member.device)?.ready;
        let (opened, _) = open_run_transfer(&mut world, &member, &group.host, RUN_TRANSFER_LENGTH)?;
        let expected = "with the certificate packet of the session the group member is ready and still suspended: \
                        CPB_STATUS_SUSPENDED";
        let claim = required(TEST, &["F-026"], "goal 9; format 6.7, 9.5; api.md 4", expected);
        let observed = format!("{how:?}: ready {ready}; open {opened:?}");
        check(&world, claim, &observed, ready && opened == cpb_status::CPB_STATUS_SUSPENDED)?;
        let call = world.cancel_suspension(host, &member.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        settle_network(&mut world, TEST)?;
        transfer_goes_through(&mut world, TEST, "goal 9; format 6.7, 9.5", &member, &group.host)?;
    }
    Ok(())
}

/// The host suspends a group member, and no certificate that says so reaches it: it begins a new session, takes no
/// certificate in it and, not knowing of the suspension, opens a transfer to the host. The host knows its own
/// suspensions and discards the setup packet.
///
/// Requirement: F-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_nothing_of_a_member_that_has_not_heard_it_is_suspended() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_sessions.rs::a_host_takes_nothing_of_a_member_that_has_not_heard_it_is_suspended";
    let mut failed = Vec::new();
    for how in [NewSession::LifetimeEnded, NewSession::PowerCameBack] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
        let member = member_at(&group, 0)?;
        let host = group.host.device;
        let call = world.suspend_member(host, &member.reference)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        let _ = deliver_holding(&mut world, |envelope| envelope.from == Participant::Device(host))?;
        let _ = begins_a_session_without_a_certificate(&mut world, TEST, &member, host, how)?;
        let (opened, _) = open_run_transfer(&mut world, &member, &group.host, RUN_TRANSFER_LENGTH)?;
        let sent: Vec<Envelope> = world.take_in_flight().into_iter().filter(is_packet).collect();
        step(
            &world,
            TEST,
            "goal 9; format 6.7, 9.5",
            "a group member that holds no certificate with its suspension opens a transfer to the host before it takes \
             a certificate in its session: CPB_STATUS_OK and a setup packet",
            &format!("{how:?}: open {opened:?}; {} packets sent", sent.len()),
            opened == cpb_status::CPB_STATUS_OK && !sent.is_empty(),
        )?;
        let expected = "the host discards the setup packet of a group member it suspended, before that member takes a \
                        certificate in its session: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SUSPENSION, nothing \
                        sent, stored or reported";
        let claim = discard_claim(TEST, &["F-026"], "goal 9; format 6.7, 9.5; api.md A.5", expected);
        for packet in sent {
            let named = cpb_check::CPB_CHECK_SUSPENSION;
            if !discards_naming(&mut world, claim, host, &packet.from_address, packet.bytes.clone(), named)? {
                failed.push(format!("F-026 {how:?}: a setup packet of the suspended member was taken"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host certifies twice more (a suspension of the member and its end), and the group member
/// restarts; the two exchange addressed session announcements, and the host's certificate packet is
/// held. Before it holds a certificate in its session, the member accepts the setup packet of a
/// transfer of the host (run `restarted_member_accepts_the_host_before_its_certificate`). Given the
/// certificate packet then, it holds the same certificate as before the restart, under the same host
/// number (run `restarted_member_takes_its_last_certificate_again`), which is the host's last
/// (impossible run `host_answers_only_with_its_last_certificate`). Restarted once more, with every
/// message of the host held, it discards that certificate packet while it holds no session of the host
/// (impossible run `no_certificate_is_taken_without_a_session_of_the_host`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_restarted_member_takes_the_host_messages_in_the_order_given() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/schedule_sessions.rs::a_restarted_member_takes_the_host_messages_in_the_order_given";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
    settle_network(&mut world, TEST)?;
    let before = state_of(&mut world, member.device)?.host_number;
    world.lose_power(member.device)?;
    let call = world.start_device(member.device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let from_host = Participant::Device(host);
    let packets = deliver_holding(&mut world, |envelope| envelope.from == from_host && is_packet(envelope))?;
    step(
        &world,
        TEST,
        "format 7.2, 9.6, 10.2",
        "once the restarted member and the host have exchanged addressed session announcements, the host sends \
         its certificate packet to the member",
        &format!("{} packets of the host held", packets.len()),
        !packets.is_empty(),
    )?;
    let mut failed = Vec::new();
    let mark = world.mark();
    let (opened, transfer) = open_run_transfer(&mut world, &group.host, &member, RUN_TRANSFER_LENGTH)?;
    let in_flight: Vec<Envelope> = world.take_in_flight();
    for envelope in &in_flight {
        world.deliver_to(envelope, Participant::Device(member.device))?;
    }
    let ready_then = state_of(&mut world, member.device)?.ready;
    let (taken, _) = transfers_taken(&world, member.device, mark, &group.host.reference);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "models/bus/bus_traces.pyv.part, run restarted_member_accepts_the_host_before_its_certificate; format \
                  9.5",
        expected: "after a restart, before it holds a group state certificate in its session, a group member accepts \
                   the setup packet of a transfer of the host: CPB_EVENT_TRANSFER_OPENED while not ready",
        strength: Strength::Required,
    };
    let observed = format!("open {opened:?}, transfer {transfer}; taken {taken:?}; ready {ready_then}");
    if record(&world, claim, &observed, !ready_then && taken.contains(&transfer))? == Outcome::Failed {
        failed.push(observed);
    }
    let mark = world.mark();
    for packet in &packets {
        world.deliver_to(packet, Participant::Device(member.device))?;
    }
    settle_network(&mut world, TEST)?;
    let after = state_of(&mut world, member.device)?;
    let last = state_of(&mut world, host)?.host_number;
    let claim = Claim {
        section: "models/bus/bus_traces.pyv.part, run restarted_member_takes_its_last_certificate_again; \
                  bus_impossible.pyv.part, run host_answers_only_with_its_last_certificate; format 6.7",
        expected: "given the certificate packet, the group member holds again the certificate it held before the \
                   restart, under the same host number, the host's last: CPB_EVENT_READY",
        ..claim
    };
    let observed = format!(
        "host number {before} before the restart, {} after; the host's last {last}; ready {}; events: {}",
        after.host_number,
        after.ready,
        event_kinds(&world, Participant::Device(member.device), mark)
    );
    let held_again = after.ready
        && after.host_number == before
        && before == last
        && reported(&world, Participant::Device(member.device), mark, cpb_event_kind::CPB_EVENT_READY);
    if record(&world, claim, &observed, held_again)? == Outcome::Failed {
        failed.push(observed);
    }
    world.lose_power(member.device)?;
    let call = world.start_device(member.device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let _ = deliver_holding(&mut world, |envelope| envelope.from == from_host)?;
    let expected = "a group member that holds no session of the host discards its certificate packet: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(
        TEST,
        &[],
        "models/bus/bus_impossible.pyv.part, run no_certificate_is_taken_without_a_session_of_the_host; format 7.5, \
         9.4",
        expected,
    );
    for packet in &packets {
        if !discards(&mut world, claim, member.device, &packet.from_address, packet.bytes.clone())? {
            failed.push("a certificate packet was taken while the member held no session of the host".to_owned());
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that the host bootstrapped but no group state names yet begins a session: the host answers
/// it and sends it no group state certificate (impossible run
/// `host_sends_no_certificate_to_a_device_outside_the_group`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_certifies_nothing_to_a_device_its_group_state_does_not_name() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/schedule_sessions.rs::host_certifies_nothing_to_a_device_its_group_state_does_not_name";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = bootstrap_captured(&mut world, TEST, &captured, &group, "bootstrapped device")?;
        let mark = world.mark();
        captured.command(&mut world, &device, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let certified = took_step(&world, &device, mark, "certificate_taken");
        let answered = holds_pipe_with(&mut world, &captured, &device, &group.host.reference)?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "models/bus/bus_impossible.pyv.part, run host_sends_no_certificate_to_a_device_outside_the_group; \
                      format 7.5, 9.6, 9.9",
            expected: "the host answers the session of a device it bootstrapped, so that the two hold a pipe, and \
                       sends no certificate packet to it while its group state does not name it",
            strength: Strength::Required,
        };
        let observed = format!(
            "the device holds a pipe with the host: {answered}; the device's steps: {}",
            steps_since(&world, &device, mark)
        );
        if record(&world, claim, &observed, answered && !certified)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
