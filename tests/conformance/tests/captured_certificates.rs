// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks a group member names when it discards a group state certificate packet or a line
//! packet, and the events of a certificate it takes (format 6.7, 9.6, 9.13; `api.md` A.2, A.5). A
//! certificate packet that names a later group state or a later epoch is discarded and the member
//! asks its host for the group state; an earlier one is discarded without a request. A certificate
//! of another Group under the same epoch, of another host, with sets of lines that do not follow
//! the line count, with a broken signature, or under a host number the rule of format 6.7 refuses,
//! is discarded naming its check. A taken certificate reports `CPB_EVENT_READY` once in each own
//! session, and the suspensions and key revocations it changes. A line packet of another group
//! state, of a line that is not the sender's or with a broken inclusion proof, is discarded naming
//! its check, and so is a display name packet of another group state or with a name that does not
//! have the hash; a display name is reported when it first comes, and a repeated one is not. The captured devices of
//! `cpb_conformance::captured` send what no honest device sends; as a group member one shows that a
//! host signs no two certificates under one host number.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group,
    captured_host_with_members, flip, join, sealed, steps_named, supported_suites, took_step,
};
use cpb_conformance::catalog::{rename_group, restart};
use cpb_conformance::group::{
    GROUP_NAME, Group, HOST_NAME, Member, event_kinds, group_with_members, new_device, reported, settle_network,
    state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{asks_to_store, devices_named, required};
use cpb_conformance::runs::{open_run_transfer, transfers_taken};
use cpb_conformance::states::snapshot;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4345_5254_4c49_4e45;
/// Two group members: one takes the packets, the other is named in them.
const TWO_MEMBERS: usize = 2;
/// One group member besides the captured ones, which takes their line packets.
const ONE_MEMBER: usize = 1;
/// The host number a group member holds while it has taken no certificate (format 6.7).
const NO_CERTIFICATE: u32 = 0;
/// The step from a number the member holds to the next one, or back to the one before it.
const ONE_STEP: u32 = 1;
/// A line index beyond the lines of the group, in the `list` of a `LineSet`, which also is not the
/// form the set of one index takes (format 5).
const LINE_BEYOND_THE_GROUP: i128 = 7;
/// The first line of a run in a `LineSet`, and a run of that line alone, which a list is no longer than at any
/// line count (format 5).
const RUN_FIRST: i128 = 1;
const RUN_OF_ONE: i128 = 1;
/// A display name other than the one whose hash the line holds.
const ANOTHER_NAME: &[u8] = b"another name";
/// Whose name a display name packet brings, as the captured devices call it (format 9.15).
const SENDER_NAME: &str = "sender";
const RECEIVER_NAME: &str = "receiver";
const GROUPS_NAME: &str = "group";
/// The values beside those of `NamedParty`.
const UNASSIGNED_NAMED_PARTIES: [i128; 2] = [0, 4];
/// The host number a group member holds for a group state without a certificate, which no issued
/// certificate has (format 6.7).
const NO_CERTIFICATE_HOST_NUMBER: u32 = 0;
/// An event reported once.
const ONCE: usize = 1;
/// An event not reported.
const NEVER: usize = 0;
/// The flag of a device event: the device is now suspended, or its key revoked.
const SET: bool = true;
/// The flag of a device event: the device is no longer suspended, or its key no longer revoked.
const CLEARED: bool = false;

/// The messages a device sends in answer to a certificate naming a later group state or epoch: its
/// state request to the host.
const ONE_STATE_REQUEST: usize = 1;
/// The messages a device sends in answer to a message it discards for any other reason.
const NOTHING_SENT: usize = 0;

/// What a device did with one message the test gave it.
struct Given {
    /// The status of `cpb_core_receive`.
    status: cpb_status,
    /// The checks its log records name.
    checks: Vec<cpb_check>,
    /// The messages it sent at once.
    sent: usize,
    /// The events it reported, as text.
    events: String,
    /// Whether it reported no event.
    no_event: bool,
    /// Whether its snapshot and records are as before.
    unchanged: bool,
}

impl Given {
    /// Whether the device discarded the message naming `check`, with no event and its snapshot and
    /// records as before, and sent exactly one message if `asks_for_state` (the state request to the
    /// host, which the caller sees the host take), else nothing.
    fn discarded_naming(&self, check: cpb_check, asks_for_state: bool) -> bool {
        let answers = if asks_for_state { ONE_STATE_REQUEST } else { NOTHING_SENT };
        self.status == cpb_status::CPB_STATUS_DISCARDED
            && self.checks.contains(&check)
            && self.no_event
            && self.sent == answers
            && self.unchanged
    }

    /// Whether the device discarded the message with no event, its snapshot and records as before, and nothing sent.
    fn discarded_quietly(&self) -> bool {
        self.status == cpb_status::CPB_STATUS_DISCARDED && self.no_event && self.sent == NOTHING_SENT && self.unchanged
    }

    /// Whether the device took the message, reported no event for it and sent nothing.
    fn brings_nothing_new(&self) -> bool {
        self.status == cpb_status::CPB_STATUS_OK && self.no_event && self.sent == NOTHING_SENT
    }

    /// The observation, for a result line.
    fn observed(&self) -> String {
        format!(
            "{:?}; checks {:?}; sent {}; events: {}; snapshot and records unchanged: {}",
            self.status, self.checks, self.sent, self.events, self.unchanged
        )
    }
}

/// Gives `device` the message `bytes` from `from_address`, and what it did with it.
fn give(world: &mut World, device: usize, from_address: &[u8], bytes: Vec<u8>) -> Result<Given, Failure> {
    let before = snapshot(world, device)?;
    let participant = Participant::Device(device);
    let mark = world.mark();
    let call = world.inject(participant, from_address, bytes)?;
    let after = snapshot(world, device)?;
    Ok(Given {
        status: call.status,
        checks: world.logs_since(participant, mark).iter().map(|log| log.check).collect(),
        sent: world.sent_since(participant, mark).len(),
        events: event_kinds(world, participant, mark),
        no_event: world.events_since(participant, mark).is_empty(),
        unchanged: before == after,
    })
}

/// A certificate packet a group member must discard, and the check it names.
struct Fault {
    /// The requirement it breaks.
    requirement: &'static str,
    /// What is wrong, for a result line.
    what: &'static str,
    /// The changes to the honest certificate before the host signs it.
    changes: Value,
    /// The changes after the host signs it.
    signed_changes: Value,
    /// The check the log names.
    check: cpb_check,
    /// Whether the member asks the host for the group state.
    asks_for_state: bool,
}

/// The certificate packets of the group state the member holds that change one thing, and what
/// the member names when it discards each.
fn certificate_faults(
    held: u32,
    epoch: u16,
    host_number: u32,
    other_line: u16,
    member_line: u16,
) -> Result<Vec<Fault>, Failure> {
    let earlier = held.checked_sub(ONE_STEP).ok_or("the member holds the first group state number")?;
    // Host number 0 is that of no certificate at all, so the lower one is above it.
    let lower = host_number
        .checked_sub(ONE_STEP)
        .filter(|lower| *lower > NO_CERTIFICATE)
        .ok_or("the member holds a host number with none above 0 below it")?;
    let number = |value: u32| Value::Number(i128::from(value));
    let none = || json::object([]);
    let malformed_set = json::object([
        ("list", Value::Array(vec![Value::Number(LINE_BEYOND_THE_GROUP)])),
        ("runs", Value::Array(Vec::new())),
        ("bitmap", bytes_change(&[])),
    ]);
    let other_suspended = json::object([("lines", Value::Array(vec![number(u32::from(other_line))]))]);
    let fault = |what, changes, signed_changes, check, asks_for_state| Fault {
        requirement: "R-018",
        what,
        changes,
        signed_changes,
        check,
        asks_for_state,
    };
    Ok(vec![
        fault(
            "a later group state number",
            json::object([("group_state_number", number(held.saturating_add(ONE_STEP)))]),
            none(),
            cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            true,
        ),
        fault(
            "a later epoch",
            json::object([("group", json::object([("epoch", number(u32::from(epoch).saturating_add(ONE_STEP)))]))]),
            none(),
            cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            true,
        ),
        fault(
            "an earlier group state number",
            json::object([("group_state_number", number(earlier))]),
            none(),
            cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            false,
        ),
        fault(
            "another Group under the same epoch",
            json::object([("group", json::object([("confirming_key", flip())]))]),
            none(),
            cpb_check::CPB_CHECK_EPOCH,
            false,
        ),
        fault(
            "another host",
            json::object([("host", number(u32::from(member_line)))]),
            none(),
            cpb_check::CPB_CHECK_HOST,
            false,
        ),
        fault(
            "a suspended set that does not follow the line count",
            json::object([("suspended", malformed_set.clone())]),
            none(),
            cpb_check::CPB_CHECK_MALFORMED,
            false,
        ),
        fault(
            "a revoked set that does not follow the line count",
            json::object([("revoked", malformed_set)]),
            none(),
            cpb_check::CPB_CHECK_MALFORMED,
            false,
        ),
        fault(
            "a changed host signature",
            none(),
            json::object([("host_signature", flip())]),
            cpb_check::CPB_CHECK_SIGNATURE,
            false,
        ),
        fault(
            "a lower host number",
            json::object([("host_number", number(lower))]),
            none(),
            cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            false,
        ),
        fault(
            "the same host number with another hash",
            json::object([("host_number", number(host_number)), ("suspended", other_suspended)]),
            none(),
            cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            false,
        ),
    ])
}

/// The certificate packets of a group state after the one the member holds, whose line count it does not know:
/// a set that is malformed for every line count it discards for its form and asks for nothing; of one whose form
/// some line count would allow it does not judge, and asks the host for that group state (format 5).
fn faults_of_sets_of_a_later_group_state(held: u32) -> [Fault; 2] {
    let later = |set: Value| {
        json::object([
            ("group_state_number", Value::Number(i128::from(held.saturating_add(ONE_STEP)))),
            ("suspended", set),
        ])
    };
    let run_of_one_line = json::object([("first", Value::Number(RUN_FIRST)), ("count", Value::Number(RUN_OF_ONE))]);
    let set = |list: Vec<Value>, runs: Vec<Value>| {
        json::object([("list", Value::Array(list)), ("runs", Value::Array(runs)), ("bitmap", bytes_change(&[]))])
    };
    [
        Fault {
            requirement: "R-099",
            what: "a later group state number and a suspended set that is malformed for every line count, a run of one \
                   line",
            changes: later(set(Vec::new(), vec![run_of_one_line])),
            signed_changes: json::object([]),
            check: cpb_check::CPB_CHECK_MALFORMED,
            asks_for_state: false,
        },
        Fault {
            requirement: "R-099",
            what: "a later group state number and a suspended set that is malformed only for the line count the \
                   member knows",
            changes: later(set(vec![Value::Number(LINE_BEYOND_THE_GROUP)], Vec::new())),
            signed_changes: json::object([]),
            check: cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            asks_for_state: true,
        },
    ]
}

/// A group member discards a group state certificate packet that breaks one rule of format 6.7 and
/// 9.6, naming the check A.5 gives that rule: a later group state or epoch with a state request to
/// the host (9.11), an earlier group state without one, another Group under the same epoch,
/// another host, sets of lines that do not follow the line count, a broken host signature, a lower
/// host number, the same host number with another hash, and the certificate it took, given again.
/// A set of a later group state it discards for its form only where no line count allows it.
///
/// Requirement: R-018
/// Requirement: R-099
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_names_the_check_of_each_certificate_it_discards() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::member_names_the_check_of_each_certificate_it_discards";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        captured.command(&mut world, &host, "certify", [])?;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, member.device)?;
        let faults =
            certificate_faults(state.group_state_number, state.epoch, state.host_number, other.line, member.line)?;
        for fault in faults.into_iter().chain(faults_of_sets_of_a_later_group_state(state.group_state_number)) {
            let changes = [
                ("peer", json::hex(&member.reference)),
                ("changes", fault.changes),
                ("signed_changes", fault.signed_changes),
            ];
            let (result, _) = captured.quietly(&mut world, &host, "certificate_to", changes)?;
            let mark = world.mark();
            let given = give(&mut world, member.device, &host.address, bytes_of(&result, "packet")?)?;
            settle_network(&mut world, TEST)?;
            let asked = took_step(&world, &host, mark, "state_request_taken");
            let section = "format 5, 6.7, 9.6, 9.11; api.md A.5";
            let expected = format!(
                "a group member discards a group state certificate packet with {}: CPB_STATUS_DISCARDED, the log \
                 names {:?}, no event; {}",
                fault.what,
                fault.check,
                if fault.asks_for_state {
                    "it sends exactly one message, a state request its host takes, and its snapshot and records \
                     stay as they were"
                } else {
                    "it sends nothing, its snapshot and records stay as they were"
                }
            );
            let observed = format!("{}; the host took a state request: {asked}", given.observed());
            let held = given.discarded_naming(fault.check, fault.asks_for_state) && asked == fault.asks_for_state;
            let claim = required(TEST, std::slice::from_ref(&fault.requirement), section, &expected);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{suite:?} {}: {observed}", fault.what));
            }
        }
        let again = sealed(
            &mut world,
            &captured,
            &host,
            &member.reference,
            Content::honest("CertificatePacketContent", json::object([])),
        )?;
        let given = give(&mut world, member.device, &host.address, again)?;
        let claim = required(
            TEST,
            &["R-018"],
            "format 6.7, 9.6; api.md A.5",
            "a group member discards the group state certificate it took in this session, given again: \
             CPB_STATUS_DISCARDED, the log names CPB_CHECK_GROUP_STATE_NUMBER, nothing sent, no event",
        );
        let observed = given.observed();
        if record(&world, claim, &observed, given.discarded_naming(cpb_check::CPB_CHECK_GROUP_STATE_NUMBER, false))?
            == Outcome::Failed
        {
            failed.push(format!("{suite:?} the same certificate twice: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How many events of `kind` a device reported since `mark`.
fn reported_count(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> usize {
    world.events_since(Participant::Device(device), mark).iter().filter(|event| event.kind == kind).count()
}

/// The captured host issues its next group state certificate with `changes` and sends it to every
/// group member; gives the mark before it.
fn certify(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    changes: Value,
) -> Result<usize, Failure> {
    let mark = world.mark();
    captured.command(world, host, "certify", [("changes", changes)])?;
    settle_network(world, test)?;
    Ok(mark)
}

/// The events one certificate made `device` report: how many `CPB_EVENT_READY`, and each
/// `CPB_EVENT_SUSPENSION_CHANGED` and `CPB_EVENT_KEY_REVOCATION_CHANGED` with its device and flag.
fn certificate_events(world: &World, device: usize, mark: usize) -> CertificateEvents {
    CertificateEvents {
        ready: reported_count(world, device, mark, cpb_event_kind::CPB_EVENT_READY),
        suspensions: devices_named(world, device, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED),
        revocations: devices_named(world, device, mark, cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED),
    }
}

/// What a group member reports of the group state certificates it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CertificateEvents {
    /// How many `CPB_EVENT_READY`.
    ready: usize,
    /// Each `CPB_EVENT_SUSPENSION_CHANGED`: the device and whether it is now suspended.
    suspensions: Vec<(Vec<u8>, bool)>,
    /// Each `CPB_EVENT_KEY_REVOCATION_CHANGED`: the device and whether its key is now revoked.
    revocations: Vec<(Vec<u8>, bool)>,
}

/// A group member that takes group state certificates reports `CPB_EVENT_READY` once in each own
/// session, at the first certificate it takes in it, and `CPB_EVENT_SUSPENSION_CHANGED` or
/// `CPB_EVENT_KEY_REVOCATION_CHANGED` where a certificate changes the suspensions or the key
/// revocations; a certificate that changes neither reports neither. After a restart, the new
/// session is not ready until a certificate is taken in it, and then reports READY once more.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn taken_certificates_report_ready_once_and_what_they_change() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::taken_certificates_report_ready_once_and_what_they_change";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let first = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let other_set = || json::object([("lines", Value::Array(vec![Value::Number(i128::from(other.line))]))]);
        let empty_set = || json::object([("lines", Value::Array(Vec::new()))]);
        let mut seen = vec![("first certificates of the session", certificate_events(&world, member.device, first))];
        let mark = certify(&mut world, TEST, &captured, &host, json::object([("suspended", other_set())]))?;
        seen.push(("a certificate that suspends the other member", certificate_events(&world, member.device, mark)));
        let mark = certify(&mut world, TEST, &captured, &host, json::object([("suspended", other_set())]))?;
        seen.push(("a certificate that changes nothing", certificate_events(&world, member.device, mark)));
        let changes = json::object([("suspended", empty_set()), ("revoked", other_set())]);
        let mark = certify(&mut world, TEST, &captured, &host, changes.clone())?;
        seen.push((
            "a certificate that lifts the suspension and revokes the key",
            certificate_events(&world, member.device, mark),
        ));
        // READY once; SUSPENSION_CHANGED and KEY_REVOCATION_CHANGED where the certificate changes them,
        // each naming the other member and the flag as it is now.
        let other_now = |flag: bool| vec![(other.reference.clone(), flag)];
        let wanted = [
            CertificateEvents { ready: ONCE, suspensions: Vec::new(), revocations: Vec::new() },
            CertificateEvents { ready: NEVER, suspensions: other_now(SET), revocations: Vec::new() },
            CertificateEvents { ready: NEVER, suspensions: Vec::new(), revocations: Vec::new() },
            CertificateEvents { ready: NEVER, suspensions: other_now(CLEARED), revocations: other_now(SET) },
        ];
        let held = seen.iter().zip(wanted).all(|((_, events), want)| *events == want);
        let claim = required(
            TEST,
            &[],
            "format 6.7, 9.6; api.md A.2",
            "a group member reports CPB_EVENT_READY once in its session, at the first group state certificate it \
             takes, and CPB_EVENT_SUSPENSION_CHANGED or CPB_EVENT_KEY_REVOCATION_CHANGED once for each certificate \
             that changes the suspensions or the key revocations, each naming the other member with the flag as it \
             is now (suspended, then released while its key is revoked), none for one that changes neither",
        );
        let observed = format!("{seen:?}");
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?} one session: {observed}"));
        }
        let observed = ready_again_after_a_restart(&mut world, TEST, &captured, &host, member.device, changes)?;
        if let Some(observed) = observed {
            failed.push(format!("{suite:?} after a restart: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The member restarts while the captured host sends no certificate: it is not ready; the host
/// then issues a certificate with `changes` and the next one: the first reports READY, the second
/// does not. Gives the observation if the check failed.
fn ready_again_after_a_restart(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
    changes: Value,
) -> Result<Option<String>, Failure> {
    captured.set(world, host, "send_certificates", Value::Bool(false))?;
    world.lose_power(device)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    let before = state_of(world, device)?.ready;
    captured.set(world, host, "send_certificates", Value::Bool(true))?;
    let mark = certify(world, test, captured, host, changes.clone())?;
    let first = reported_count(world, device, mark, cpb_event_kind::CPB_EVENT_READY);
    let after = state_of(world, device)?.ready;
    let mark = certify(world, test, captured, host, changes)?;
    let second = reported_count(world, device, mark, cpb_event_kind::CPB_EVENT_READY);
    let claim = required(
        test,
        &[],
        "format 6.7, 9.6; api.md 5.3, A.2",
        "after a restart, a group member is not ready until it takes a group state certificate in its new session; \
         the first it takes reports CPB_EVENT_READY and sets ready, the next one reports no CPB_EVENT_READY",
    );
    let observed = format!("ready before {before}, after {after}; READY at the first {first}, at the next {second}");
    let held = !before && after && first == ONCE && second == NEVER;
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// The display names `device` reported for the key reference `peer` since `mark`.
fn names_of(world: &World, device: usize, mark: usize, peer: &[u8]) -> Vec<Vec<u8>> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME)
        .filter_map(|event| match &event.detail {
            EventDetail::Device { device, display_name, .. } if device.as_slice() == peer => Some(display_name.clone()),
            _ => None,
        })
        .collect()
}

/// The record of the last group state certificate the host issued.
const CERTIFICATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE;
/// The different certificates a group member takes at the least in the test below: the first of the group
/// state, the one that suspends, the one that lifts the suspension and the one of the last order.
const DIFFERENT_CERTIFICATES: usize = 4;

/// The host number of each group state certificate the captured device took since `mark` with the hash of
/// everything its host signed in it, in the order it took them.
fn certificates_taken(world: &World, device: &CapturedDevice, mark: usize) -> Vec<(i128, String)> {
    steps_named(world, device, mark, "certificate_taken")
        .iter()
        .filter_map(|step| {
            let number = step.get("host_number").and_then(Value::as_number)?;
            let whole = step.get("reference").and_then(Value::as_text)?;
            Some((number, whole.to_owned()))
        })
        .collect()
}

/// The host of `group` issues certificates, is started again, issues another, and loses its power with the
/// next one signed and its write come to `written`; started again, it takes one more order.
fn certifies_through_restarts(
    world: &mut World,
    test: &str,
    group: &Group,
    written: AfterPowerLoss,
) -> Result<(), Failure> {
    const SECTION: &str = "api.md 7.1, format 6.7";
    let host = group.host.device;
    let member = group.members.first().ok_or("the group has no member")?;
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(world, test, SECTION, call)?;
    settle_network(world, test)?;
    restart(world, test, host)?;
    let call = world.cancel_suspension(host, &member.reference)?;
    step_ok(world, test, SECTION, call)?;
    settle_network(world, test)?;
    world.left_unconfirmed.push((host, CERTIFICATE));
    let call = world.suspend_member(host, &member.reference)?;
    step_ok(world, test, SECTION, call)?;
    settle_network(world, test)?;
    let asked = asks_to_store(world, host, CERTIFICATE);
    step(
        world,
        test,
        "format 6.7; api.md 5.2",
        "a host that suspends a group member asks to write the group state certificate",
        &format!("asked to write it: {asked}"),
        asked,
    )?;
    world.lose_power_choosing(host, |_| written)?;
    world.left_unconfirmed.clear();
    let call = world.start_device(host, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    let call = world.certify_group_state(host)?;
    step_ok(world, test, SECTION, call)?;
    settle_network(world, test)
}

/// A host signs no two group state certificates of one group state under one host number for its group
/// members, also after it was started again and after the power failed at the write of one, which is then
/// lost or written: each certificate a captured group member takes is the one it took before, whole, or has a
/// higher host number (format 6.7).
///
/// Requirement: T-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_sends_no_two_certificates_under_one_host_number() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::a_host_sends_no_two_certificates_under_one_host_number";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for written in [AfterPowerLoss::Old, AfterPowerLoss::New] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
            let mark = world.mark();
            let witness = join(&mut world, TEST, &captured, &mut group, "captured member")?;
            certifies_through_restarts(&mut world, TEST, &group, written)?;
            let mut taken = certificates_taken(&world, &witness, mark);
            taken.dedup();
            let numbers: Vec<i128> = taken.iter().map(|(number, _)| *number).collect();
            let claim = required(
                TEST,
                &["T-106"],
                "format 6.7, 9.6; api.md 5.2, 7.1",
                "each group state certificate a group member gets from its host is the one it got before, with \
                 nothing in it changed, or has a higher host number, also after the host was started again and \
                 after it lost its power with a certificate signed and its write unconfirmed; each order to the \
                 host after a start brings the group member the next certificate",
            );
            let observed = format!(
                "the write the power failed at came to {written:?}: host numbers of the different certificates, in \
                 the order taken: {numbers:?}"
            );
            let held = taken.len() >= DIFFERENT_CERTIFICATES && numbers.is_sorted_by(|before, after| before < after);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group state number a captured device holds.
fn captured_number(world: &mut World, captured: &Captured, device: &CapturedDevice) -> Result<i128, Failure> {
    let state = captured.command(world, device, "state", [])?;
    match state.get("group_state_number") {
        Some(Value::Number(number)) => Ok(*number),
        _ => Err(Failure::from("the captured device holds no group state")),
    }
}

/// A group of the host, one group member and two captured group members, all in the same group
/// state; gives the group, the member, and the two captured members.
fn group_with_two_captured(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<(Group, usize, CapturedDevice, CapturedDevice), Failure> {
    let mut group = group_with_members(world, test, suite, ONE_MEMBER)?;
    let member = group.members.first().ok_or("the group has no member")?.device;
    let sender = join(world, test, captured, &mut group, "captured member")?;
    let lender = join(world, test, captured, &mut group, "second captured member")?;
    settle_network(world, test)?;
    let held = i128::from(state_of(world, member)?.group_state_number);
    let numbers = [captured_number(world, captured, &sender)?, captured_number(world, captured, &lender)?];
    step(
        world,
        test,
        "format 9.7",
        "the group member and both captured group members hold the same group state",
        &format!("member {held}, captured {numbers:?}"),
        numbers.iter().all(|number| *number == held),
    )?;
    Ok((group, member, sender, lender))
}

/// A group member discards a line packet that breaks one rule of format 9.13, naming the check A.5
/// gives that rule: another group state number, without asking the host for the group state; the
/// line of another device; a broken inclusion proof. It takes a line that it holds already once more, and
/// neither reports nor sends anything for it.
///
/// Requirement: R-059
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_names_the_check_of_each_line_packet_it_discards() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::member_names_the_check_of_each_line_packet_it_discards";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, member, sender, lender) = group_with_two_captured(&mut world, TEST, &captured, suite)?;
        let held = state_of(&mut world, member)?.group_state_number;
        let peer = world.key_reference_of(member)?;
        let line_packet = |world: &mut World, members: Vec<(&'static str, Value)>| -> Result<Vec<u8>, Failure> {
            let mut request = vec![("peer", json::hex(&peer))];
            request.extend(members);
            let (result, _) = captured.quietly(world, &sender, "line_packet_to", request)?;
            Ok(bytes_of(&result, "packet")?)
        };
        let later = Value::Number(i128::from(held.saturating_add(ONE_STEP)));
        let faults = [
            (
                "another group state number",
                sealed(
                    &mut world,
                    &captured,
                    &sender,
                    &peer,
                    Content::honest("LinePacketContent", json::object([("group_state_number", later)])),
                )?,
                cpb_check::CPB_CHECK_GROUP_STATE_NUMBER,
            ),
            (
                "the line of another device",
                line_packet(&mut world, vec![("lender", Value::Text(lender.name.clone()))])?,
                cpb_check::CPB_CHECK_LINE_NOT_HELD,
            ),
            (
                "a broken inclusion proof",
                line_packet(&mut world, vec![("change_proof", Value::Bool(true))])?,
                cpb_check::CPB_CHECK_INCLUSION_PROOF,
            ),
        ];
        for (what, packet, check) in faults {
            let given = give(&mut world, member, &sender.address, packet)?;
            let expected = format!(
                "a group member discards a line packet with {what}: CPB_STATUS_DISCARDED, the log names {check:?}, \
                 nothing sent (no state request), no event"
            );
            let claim = required(TEST, &["R-059"], "format 9.13; api.md A.5", &expected);
            let observed = given.observed();
            if record(&world, claim, &observed, given.discarded_naming(check, false))? == Outcome::Failed {
                failed.push(format!("{suite:?} {what}: {observed}"));
            }
        }
        let again = line_packet(&mut world, Vec::new())?;
        let given = give(&mut world, member, &sender.address, again)?;
        let claim = required(
            TEST,
            &["R-059"],
            "format 9.13; api.md A.2",
            "a group member takes a line packet with a line that it holds already, and neither reports nor sends \
             anything for it",
        );
        let observed = given.observed();
        if record(&world, claim, &observed, given.brings_nothing_new())? == Outcome::Failed {
            failed.push(format!("{suite:?} the line packet again: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What `sender` seals to the device of `peer`: a display name packet with the name of `named_party` and `changes`.
fn display_name_packet(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    peer: &[u8],
    (named_party, changes): (&str, Value),
) -> Result<Vec<u8>, Failure> {
    let request =
        [("peer", json::hex(peer)), ("named_party", Value::Text(named_party.to_owned())), ("changes", changes)];
    let (result, _) = captured.quietly(world, sender, "display_name_to", request)?;
    Ok(bytes_of(&result, "packet")?)
}

/// A display name packet that breaks one rule of format 9.15.
struct WrongName {
    /// What is wrong, for a result line.
    what: &'static str,
    packet: Vec<u8>,
    /// The check that api.md A.5 gives the rule.
    check: cpb_check,
    /// Whether it says to bring the name of its sender, the only one that the host takes.
    is_of_the_sender: bool,
}

/// The display name packets of `sender` for the device of `peer`, which holds the group state `number`, that break
/// one rule of format 9.15 each.
fn wrong_names(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    (peer, number): (&[u8], u32),
) -> Result<Vec<WrongName>, Failure> {
    let later = || json::object([("group_state_number", Value::Number(i128::from(number.saturating_add(ONE_STEP))))]);
    let another_name = || json::object([("name", json::object([("name", bytes_change(ANOTHER_NAME))]))]);
    let another_salt = json::object([("name", json::object([("salt", flip())]))]);
    let of_the_receiver = json::object([("named_party", Value::Text(RECEIVER_NAME.to_owned()))]);
    let of_the_sender = json::object([("named_party", Value::Text(SENDER_NAME.to_owned()))]);
    let (malformed, of_another_state) = (cpb_check::CPB_CHECK_MALFORMED, cpb_check::CPB_CHECK_GROUP_STATE_NUMBER);
    let mut wrong = vec![
        ("the number of a later group state", (SENDER_NAME, later()), of_another_state, true),
        (
            "the name of the group and the number of a later group state",
            (GROUPS_NAME, later()),
            of_another_state,
            false,
        ),
        ("another name of the sender", (SENDER_NAME, another_name()), malformed, true),
        ("another salt", (SENDER_NAME, another_salt), malformed, true),
        ("another name of the group", (GROUPS_NAME, another_name()), malformed, false),
        ("the name of the sender as that of the receiver", (SENDER_NAME, of_the_receiver), malformed, false),
        ("the name of the group as that of the sender", (GROUPS_NAME, of_the_sender), malformed, true),
    ];
    for value in UNASSIGNED_NAMED_PARTIES {
        let nobody = json::object([("named_party", Value::Number(value))]);
        wrong.push(("a named_party without a meaning", (SENDER_NAME, nobody), malformed, true));
    }
    let mut packets = Vec::new();
    for (what, name, check, is_of_the_sender) in wrong {
        let packet = display_name_packet(world, captured, sender, peer, name)?;
        packets.push(WrongName { what, packet, check, is_of_the_sender });
    }
    Ok(packets)
}

/// A group member and the host discard a display name packet that breaks one rule of format 9.15, naming the check A.5
/// gives that rule: the number of another group state, a name or a salt that does not give the hash, the name of
/// another party, a `named_party` without a meaning. Each reported the name of the sender when it came first; the
/// packet given again, byte for byte or sealed anew, is taken and brings no event. A group member also takes the name
/// of the group from another group member, for the hash alone decides; the host takes from a group member its own name
/// alone. Whatever came, the receiver holds what it held of the sender: it takes its transfer.
///
/// Requirement: R-107
/// Requirement: T-145
/// Requirement: T-146
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_name_the_check_of_each_display_name_packet_they_discard() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_certificates.rs::devices_name_the_check_of_each_display_name_packet_they_discard";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let first = world.mark();
        let (group, member, sender, _) = group_with_two_captured(&mut world, TEST, &captured, suite)?;
        for (device, is_host, row) in [(member, false, "T-145"), (group.host.device, true, "T-146")] {
            let who = if is_host { "the host" } else { "a group member" };
            let peer = world.key_reference_of(device)?;
            let number = state_of(&mut world, device)?.group_state_number;
            for wrong in wrong_names(&mut world, &captured, &sender, (&peer, number))? {
                let WrongName { what, packet, check, is_of_the_sender } = wrong;
                let given = give(&mut world, device, &sender.address, packet)?;
                let expected = format!(
                    "{who} discards a display name packet with {what}: CPB_STATUS_DISCARDED, the log names {check:?}, \
                     nothing sent, no event"
                );
                // The host takes from a group member no name but its own, whatever else is wrong (T-146).
                let is_named =
                    given.discarded_naming(check, false) || (is_host && !is_of_the_sender && given.discarded_quietly());
                let claim = required(TEST, &["R-107"], "format 9.15; api.md A.5", &expected);
                let observed = given.observed();
                if record(&world, claim, &observed, is_named)? == Outcome::Failed {
                    failed.push(format!("{suite:?}, {who}, {what}: {observed}"));
                }
            }
            let nothing = || json::object([]);
            let own = display_name_packet(&mut world, &captured, &sender, &peer, (SENDER_NAME, nothing()))?;
            let of_the_group = display_name_packet(&mut world, &captured, &sender, &peer, (GROUPS_NAME, nothing()))?;
            let anew = give(&mut world, device, &sender.address, own.clone())?;
            let same_bytes = give(&mut world, device, &sender.address, own)?;
            let group_name = give(&mut world, device, &sender.address, of_the_group)?;
            let mut names = names_of(&world, device, first, &sender.reference);
            // Once in each session and group state of the time before (T-146).
            names.dedup();
            let rows = [row, "R-107"];
            let expected = format!(
                "{who} reports the display name of a group member by CPB_EVENT_PEER_DISPLAY_NAME; it takes the \
                 packet with that name again, sealed anew or byte for byte, with no event and nothing sent; the name \
                 of the group from a group member {}",
                if is_host { "it discards" } else { "it takes as well, with no event" }
            );
            let claim = required(TEST, &rows, "format 9.15; api.md A.2", &expected);
            let observed = format!(
                "names reported {:?}; sealed anew: {}; byte for byte: {}; the name of the group: {}",
                names.iter().map(|name| String::from_utf8_lossy(name)).collect::<Vec<_>>(),
                anew.observed(),
                same_bytes.observed(),
                group_name.observed()
            );
            let group_name_held =
                if is_host { group_name.discarded_quietly() } else { group_name.brings_nothing_new() };
            let held = names == [sender.name.as_bytes()]
                && anew.brings_nothing_new()
                && same_bytes.brings_nothing_new()
                && group_name_held;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{suite:?}, {who}: {observed}"));
            }
            let setup = Content::honest("SetupPacketContent", json::object([]));
            let setup = sealed(&mut world, &captured, &sender, &peer, setup)?;
            let mark = world.mark();
            let call = world.inject(Participant::Device(device), &sender.address, setup)?;
            let is_taken =
                reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
            let expected = format!("{who} that discarded display names of a group member takes its setup packet");
            let claim = required(TEST, &["R-107"], "format 9.5, 9.15", &expected);
            let observed = format!("{:?}, transfer opened {is_taken}", call.status);
            if record(&world, claim, &observed, is_taken)? == Outcome::Failed {
                failed.push(format!("{suite:?}, {who}, setup packet: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapped device, which no group state names yet, takes from the host the name of the host alone: it reports it
/// once, takes it again with no event, and discards one that does not have the hash and the name of the group.
///
/// Requirement: T-144
/// Requirement: R-107
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_takes_the_name_of_the_host_alone() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::a_bootstrapped_device_takes_the_name_of_the_host_alone";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        let mark = world.mark();
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"bootstrapped device")?;
        let peer = world.key_reference_of(device)?;
        let (line, _) = captured.quietly(&mut world, &host, "line_packet_to", [("peer", json::hex(&peer))])?;
        world.inject(Participant::Device(device), &host.address, bytes_of(&line, "packet")?)?;
        let another_name = json::object([("name", json::object([("name", bytes_change(ANOTHER_NAME))]))]);
        let mut given = Vec::new();
        for name in [
            (SENDER_NAME, another_name),
            (GROUPS_NAME, json::object([])),
            (SENDER_NAME, json::object([])),
            (SENDER_NAME, json::object([])),
        ] {
            let packet = display_name_packet(&mut world, &captured, &host, &peer, name)?;
            given.push(give(&mut world, device, &host.address, packet)?);
        }
        let names = names_of(&world, device, mark, &host.reference);
        let claim = required(
            TEST,
            &["T-144", "R-107"],
            "format 9.15, C.3; api.md A.2, A.5",
            "a bootstrapped device discards a name of the host without the hash in its line, naming \
             CPB_CHECK_MALFORMED, and the name of the group; it takes the name of the host, by one \
             CPB_EVENT_PEER_DISPLAY_NAME, and once more with no event",
        );
        let observed = format!(
            "names reported {:?}; another name, the group, the host, the host again: {:?}",
            names.iter().map(|name| String::from_utf8_lossy(name)).collect::<Vec<_>>(),
            given.iter().map(Given::observed).collect::<Vec<_>>()
        );
        let held = matches!(given.as_slice(), [another, group, taken, again]
            if another.discarded_naming(cpb_check::CPB_CHECK_MALFORMED, false)
                && group.discarded_quietly()
                && taken.status == cpb_status::CPB_STATUS_OK
                && again.brings_nothing_new())
            && names == [HOST_NAME];
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The new display name of the group, which makes the next group state.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// The transfer a group member opens to another while one is not ready: one packet.
const ONE_PACKET: u32 = 1;

/// A host line of the group state the captured host holds, given to group member `device`; gives
/// the mark before it.
fn give_host_line(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    member: &Member,
) -> Result<usize, Failure> {
    let result = captured.command(
        world,
        host,
        "host_line",
        [("peer", json::hex(&member.reference)), ("changes", json::object([]))],
    )?;
    let mark = world.mark();
    world.inject(Participant::Device(member.device), &host.address, bytes_of(&result, "bytes")?)?;
    settle_network(world, test)?;
    Ok(mark)
}

/// A group member that takes a new group state in its session is not ready until it takes a
/// certificate of that group state (format 9.5): `ready` is false, `cpb_core_open_transfer` to
/// another group member gives `CPB_STATUS_NOT_READY`, and it discards the setup packet of a ready
/// group member naming `CPB_CHECK_CERTIFICATE_FIRST`; the certificate then reports
/// `CPB_EVENT_READY` once more. A group state update packet, which brings a group state with its
/// certificate, reports `CPB_EVENT_GROUP_STATE_ACCEPTED` and then `CPB_EVENT_READY`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_group_state_waits_for_its_certificate() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_certificates.rs::a_new_group_state_waits_for_its_certificate";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        captured.set(&mut world, &host, "send_updates", Value::Bool(false))?;
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        // The other takes the new group state first, so that it takes the line the member announces in
        // it (format 7.5) and may send to it.
        give_host_line(&mut world, TEST, &captured, &host, &other)?;
        let taken = give_host_line(&mut world, TEST, &captured, &host, &member)?;
        let (result, _) = captured.quietly(
            &mut world,
            &host,
            "certificate_to",
            [("peer", json::hex(&other.reference)), ("changes", json::object([]))],
        )?;
        world.inject(Participant::Device(other.device), &host.address, bytes_of(&result, "packet")?)?;
        settle_network(&mut world, TEST)?;
        let accepted = reported_count(&world, member.device, taken, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let ready_events = reported_count(&world, member.device, taken, cpb_event_kind::CPB_EVENT_READY);
        let ready = state_of(&mut world, member.device)?.ready;
        let (opened, _) = open_run_transfer(&mut world, &member, &other, ONE_PACKET)?;
        let mark = world.mark();
        let (sent, transfer) = open_run_transfer(&mut world, &other, &member, ONE_PACKET)?;
        settle_network(&mut world, TEST)?;
        let checks: Vec<cpb_check> =
            world.logs_since(Participant::Device(member.device), mark).iter().map(|log| log.check).collect();
        let (taken_transfers, _) = transfers_taken(&world, member.device, mark, &other.reference);
        let claim = required(
            TEST,
            &[],
            "format 9.5; api.md 5.3, 6.1, A.5",
            "a group member that took a new group state without its certificate is not ready: no CPB_EVENT_READY, \
             ready false, cpb_core_open_transfer to another group member gives CPB_STATUS_NOT_READY, and the setup \
             packet of a ready group member is discarded naming CPB_CHECK_CERTIFICATE_FIRST",
        );
        let observed = format!(
            "GROUP_STATE_ACCEPTED {accepted}, READY {ready_events}, ready {ready}; open to the other {opened:?}; the \
             other opened {sent:?}, checks {checks:?}, transfer {transfer} taken {}",
            taken_transfers.contains(&transfer)
        );
        let held = accepted == ONCE
            && ready_events == NEVER
            && !ready
            && opened == cpb_status::CPB_STATUS_NOT_READY
            && sent == cpb_status::CPB_STATUS_OK
            && checks.contains(&cpb_check::CPB_CHECK_CERTIFICATE_FIRST)
            && !taken_transfers.contains(&transfer);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?} before the certificate: {observed}"));
        }
        if let Some(observed) = ready_with_the_certificate(&mut world, TEST, &captured, &host, &group, &member)? {
            failed.push(format!("{suite:?} {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A certificate of the new group state with host number 0, which stands for none, is discarded naming
/// `CPB_CHECK_MALFORMED` (format 3.5, 13.1); the certificate of the new group state makes the member ready
/// with one `CPB_EVENT_READY`; then a next group state reaches it in a group state update packet, after its
/// state request, and it reports `CPB_EVENT_GROUP_STATE_ACCEPTED` before `CPB_EVENT_READY`. Gives the
/// observation if a check failed.
fn ready_with_the_certificate(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    group: &Group,
    member: &Member,
) -> Result<Option<String>, Failure> {
    let unnumbered = json::object([("host_number", Value::Number(i128::from(NO_CERTIFICATE_HOST_NUMBER)))]);
    let (result, _) = captured.quietly(
        world,
        host,
        "certificate_to",
        [("peer", json::hex(&member.reference)), ("changes", unnumbered)],
    )?;
    let given = give(world, member.device, &host.address, bytes_of(&result, "packet")?)?;
    let claim = required(
        test,
        &[],
        "format 3.5, 6.7, 13.1; api.md 5.3, A.5",
        "a certificate of the group state the group member holds without one, with host_number 0, which stands for \
         none: CPB_STATUS_DISCARDED, the log names CPB_CHECK_MALFORMED, nothing sent, no event, the snapshot and records as before",
    );
    let observed = given.observed();
    let held = given.discarded_naming(cpb_check::CPB_CHECK_MALFORMED, false);
    if record(world, claim, &observed, held)? == Outcome::Failed {
        return Ok(Some(format!("with host number 0: {observed}")));
    }
    let (result, _) = captured.quietly(
        world,
        host,
        "certificate_to",
        [("peer", json::hex(&member.reference)), ("changes", json::object([]))],
    )?;
    let mark = world.mark();
    world.inject(Participant::Device(member.device), &host.address, bytes_of(&result, "packet")?)?;
    let first = reported_count(world, member.device, mark, cpb_event_kind::CPB_EVENT_READY);
    let ready = state_of(world, member.device)?.ready;
    let claim = required(
        test,
        &[],
        "format 9.5, 9.6; api.md 5.3, A.2",
        "the certificate of the new group state makes the group member ready: one CPB_EVENT_READY, ready true",
    );
    let observed = format!("READY {first}, ready {ready}");
    if record(world, claim, &observed, first == ONCE && ready)? == Outcome::Failed {
        return Ok(Some(format!("with the certificate: {observed}")));
    }
    captured.set(world, host, "send_certificates", Value::Bool(true))?;
    captured.set(world, host, "send_updates", Value::Bool(true))?;
    let mark = world.mark();
    rename_group(world, test, group, GROUP_NAME)?;
    let order: Vec<cpb_event_kind> = world
        .events_since(Participant::Device(member.device), mark)
        .iter()
        .map(|event| event.kind)
        .filter(|kind| [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_READY].contains(kind))
        .collect();
    let ready = state_of(world, member.device)?.ready;
    let claim = required(
        test,
        &[],
        "format 9.5, 9.7; api.md A.2",
        "a group state update packet brings the next group state with its certificate: the group member reports \
         CPB_EVENT_GROUP_STATE_ACCEPTED, then CPB_EVENT_READY, and is ready",
    );
    let observed = format!("events {order:?}, ready {ready}");
    let held = order == [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_READY] && ready;
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then(|| format!("in an update packet: {observed}")))
}

/// A new group state lifts the suspensions and key revocations of the certificates before it
/// without events of their own: the group member reports `CPB_EVENT_GROUP_STATE_ACCEPTED` and no
/// `CPB_EVENT_SUSPENSION_CHANGED` or `CPB_EVENT_KEY_REVOCATION_CHANGED`, and `cpb_core_get_peer`
/// no longer marks the other group member. The first certificate of the new group state reports its
/// marks from none: the suspension it carries again is reported as set (format 6.7, 9.6, 9.13;
/// api.md 5.3, A.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_group_state_lifts_the_marks_without_their_events() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_certificates.rs::a_new_group_state_lifts_the_marks_without_their_events";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let other_set = || json::object([("lines", Value::Array(vec![Value::Number(i128::from(other.line))]))]);
        let marks = json::object([("suspended", other_set()), ("revoked", other_set())]);
        let mark = certify(&mut world, TEST, &captured, &host, marks)?;
        let set = certificate_events(&world, member.device, mark);
        let other_now = |flag: bool| vec![(other.reference.clone(), flag)];
        let marked = CertificateEvents { ready: NEVER, suspensions: other_now(SET), revocations: other_now(SET) };
        step(
            &world,
            TEST,
            "format 6.7, 9.6; api.md A.2",
            "a group member takes a certificate that suspends another group member and revokes its key",
            &format!("{set:?}"),
            set == marked,
        )?;
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        captured.set(&mut world, &host, "send_updates", Value::Bool(false))?;
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        let taken = give_host_line(&mut world, TEST, &captured, &host, &member)?;
        let accepted = reported_count(&world, member.device, taken, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let lifted = certificate_events(&world, member.device, taken);
        let peer = world.devices.get_mut(member.device).ok_or("no such device")?.peer_named(&other.reference)?;
        let shown = peer.map(|peer| (peer.suspended, peer.key_revoked));
        let claim = required(
            TEST,
            &[],
            "format 6.7, 9.13; api.md 5.3, A.2",
            "a group member that takes a new group state reports CPB_EVENT_GROUP_STATE_ACCEPTED and no \
             CPB_EVENT_SUSPENSION_CHANGED or CPB_EVENT_KEY_REVOCATION_CHANGED for the marks it lifts; \
             cpb_core_get_peer no longer shows the other group member suspended or its key revoked",
        );
        let observed = format!("GROUP_STATE_ACCEPTED {accepted}; {lifted:?}; suspended and revoked shown {shown:?}");
        let empty = CertificateEvents { ready: NEVER, suspensions: Vec::new(), revocations: Vec::new() };
        let held = accepted == ONCE && lifted == empty && shown.is_none_or(|marks| marks == (CLEARED, CLEARED));
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?} new group state: {observed}"));
        }
        // A certificate names devices by their lines: the member learns whose line it marks from the
        // announcement of the other in the new group state (format 7.5).
        give_host_line(&mut world, TEST, &captured, &host, &other)?;
        let changes = json::object([("suspended", other_set())]);
        let (result, _) = captured.quietly(
            &mut world,
            &host,
            "certificate_to",
            [("peer", json::hex(&member.reference)), ("changes", changes)],
        )?;
        let mark = world.mark();
        world.inject(Participant::Device(member.device), &host.address, bytes_of(&result, "packet")?)?;
        let first = certificate_events(&world, member.device, mark);
        let claim = required(
            TEST,
            &[],
            "format 6.7, 9.6; api.md A.2",
            "the first certificate of the new group state reports its marks from none: CPB_EVENT_READY once and \
             CPB_EVENT_SUSPENSION_CHANGED setting the suspension it carries, no key revocation",
        );
        let observed = format!("{first:?}");
        let want = CertificateEvents { ready: ONCE, suspensions: other_now(SET), revocations: Vec::new() };
        if record(&world, claim, &observed, first == want)? == Outcome::Failed {
            failed.push(format!("{suite:?} first certificate: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
