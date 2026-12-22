// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device takes of the group state messages that a host, a group member or a group owner
//! whose keys the attacker holds makes under those keys, where no honest one would send them (goals,
//! Outside the Bus): display names whose hashes do not match, owner requests with a message of
//! another kind or two authorizations, group state certificates that swap one under the same host
//! number, host lines and bootstrap packets whose proofs or keys do not match, group state update
//! packets that are malformed or earlier than the group state the receiver holds, data packets with
//! an end of transfer beyond its two values, and update unavailable packets from a group member.
//! The captured devices of `cpb_conformance::captured` make them; the honest message after them
//! shows that what the device refused was the change alone.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    BOOTSTRAPPING, CLEAR, Captured, CapturedDevice, Content, OwnerKeys, PAIR, SIGNED_BY_SENDER, TAG_CHANGED,
    bootstrap_with_captured_code, bytes_change, bytes_of, captured_host_group, captured_host_with_members, flip, join,
    join_captured_host, latest_announcement, owner_held_group, owner_held_group_of_a_captured_host, sealed,
    sealed_bytes, start_and_pair, supported_suites,
};
use cpb_conformance::catalog::remove_member;
use cpb_conformance::group::{
    Group, HOST_NAME, Member, admit_held_devices, approve_held_devices, begin_member_sessions, event_kinds,
    group_with_members, new_device, next_group_state, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{discard_claim, discards, discards_naming, message_kind, stops_for_good, takes_nothing};
use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs, Vector};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_core_state, cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x0047_524f_5550_5354;
/// The address an owner request comes from: the network does not bind it to the tool.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The step between the number of the group state a device holds and the next one the owner's
/// application signs: one above it is the alternate group state with another host (format 6.1).
const NEXT_GROUP_STATE: u32 = 2;
/// The host responses a host sends to one owner request (format C.3).
const ONE_HOST_RESPONSE: usize = 1;
/// The receivers a change of permissions names.
const ONE_RECEIVER: u16 = 1;
/// The data packets of the transfer a group member opens to a captured one.
const TRANSFER_LENGTH: u32 = 1;
/// The application protocol of that transfer.
const TRANSFER_PROTOCOL: u16 = 9;
/// Two owner request authorizations in one request, one more than format 11.3 allows.
const TWO_AUTHORIZATIONS: i128 = 2;
/// The one authorization of an honest request for the admission requests.
const ONE_AUTHORIZATION: i128 = 1;
/// A line index beyond the lines of a group of two, in the `list` of a `LineSet`, which also is not
/// the form the set of one index takes (format 5).
const LINE_BEYOND_THE_GROUP: i128 = 7;
/// A value of `end_of_transfer` other than 0 or 1 (format 9.5).
const END_OF_TRANSFER_BEYOND_ITS_VALUES: i128 = 2;
/// A display name of the host other than the one in the group state it holds.
const ANOTHER_HOST_NAME: &[u8] = b"another host name";
/// The structure of the content of an owner request (format 11.3).
const OWNER_REQUEST_CONTENT: &str = "OwnerRequestContent";
/// The name a new device of a test proposes.
const NEW_DEVICE_NAME: &[u8] = b"new device";
/// Two group members: one takes the certificates, the other is suspended in one.
const TWO_MEMBERS: usize = 2;
/// The line index of a group member's line in a group of a host and one group member, which is not
/// the host's (format 6.1).
const LINE_OF_THE_FIRST_MEMBER: i128 = 1;

/// The host takes a full group state only with display names whose hashes match: a group name or a
/// member's name under another salt than the one the owner signed the hash of makes it take
/// nothing of the full group state, nor of one with two lines of one key; the honest one after them it
/// takes (format 6.2, 6.3, 6.4).
/// Requirement: R-014
/// Requirement: R-015
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_takes_no_full_group_state_whose_display_names_do_not_match() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::host_takes_no_full_group_state_whose_display_names_do_not_match";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let host = group.host.device;
        let held = state_of(&mut world, host)?.group_state_number;
        let next = held.saturating_add(NEXT_GROUP_STATE);
        let members =
            Value::Array(vec![json::object([("key", json::hex(&group.host.key)), ("name", json::hex(HOST_NAME))])]);
        let changed_names = [
            json::object([("group_name", json::object([("salt", flip())]))]),
            json::object([("member_names", Value::Array(vec![json::object([("salt", flip())])]))]),
        ];
        for display_names in changed_names {
            let full = full_group_state(
                &mut world,
                &captured,
                &owner,
                &members,
                next,
                json::object([("display_names", display_names)]),
            )?;
            let request = owner_request(&world, &captured, &owner, &group, vec![json::hex(&full)], 0)?;
            let mark = world.mark();
            world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
            settle_network(&mut world, TEST)?;
            let participant = Participant::Device(host);
            let number = state_of(&mut world, host)?.group_state_number;
            let claim = Claim {
                test: TEST,
                requirements: &["R-015"],
                section: "format 6.3, 6.4, 11.3",
                expected: "the host takes no full group state whose group name or member name does not hash to the \
                           value the owner signed: no CPB_EVENT_GROUP_STATE_ACCEPTED, its group state stays",
                strength: Strength::Required,
            };
            let observed =
                format!("group state {number}, held {held}; events: {}", event_kinds(&world, participant, mark));
            let held_state =
                number == held && !reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
            if record(&world, claim, &observed, held_state)? == Outcome::Failed {
                failed.push(format!("R-015 {suite:?}: {observed}"));
            }
        }
        let host_line = json::object([("key", json::hex(&group.host.key)), ("name", json::hex(HOST_NAME))]);
        let twice = Value::Array(vec![host_line.clone(), host_line]);
        let full = full_group_state(&mut world, &captured, &owner, &twice, next, json::object([]))?;
        let request = owner_request(&world, &captured, &owner, &group, vec![json::hex(&full)], 0)?;
        let claim = discard_claim(
            TEST,
            &["R-014"],
            "format 6.2, 6.4",
            "the host takes no full group state with two lines of one key: no CPB_EVENT_GROUP_STATE_ACCEPTED, its \
             group state stays",
        );
        if !takes_nothing(&mut world, claim, host, OWNER_ADDRESS, request)? {
            failed.push(format!("R-014 {suite:?}: a full group state with two lines of one key changed something"));
        }
        let full = full_group_state(&mut world, &captured, &owner, &members, next, json::object([]))?;
        let request = owner_request(&world, &captured, &owner, &group, vec![json::hex(&full)], 0)?;
        let mark = world.mark();
        world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
        settle_network(&mut world, TEST)?;
        let participant = Participant::Device(host);
        step(
            &world,
            TEST,
            "format 6.4, 11.3",
            "the host takes the same full group state with the display names the owner signed: it reports \
             CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, participant, mark),
            reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host discards a full group state under the number of the group state it holds whose
/// content differs from it, naming `CPB_CHECK_CONFLICTING_GROUP_STATE`: its group state stays.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_a_full_group_state_that_differs_under_the_number_it_holds() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::host_discards_a_full_group_state_that_differs_under_the_number_it_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let host = group.host.device;
        let held = state_of(&mut world, host)?.group_state_number;
        let members = Value::Array(vec![json::object([
            ("key", json::hex(&group.host.key)),
            ("name", json::hex(ANOTHER_HOST_NAME)),
        ])]);
        let full = full_group_state(&mut world, &captured, &owner, &members, held, json::object([]))?;
        let request = owner_request(&world, &captured, &owner, &group, vec![json::hex(&full)], 0)?;
        let mark = world.mark();
        world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
        settle_network(&mut world, TEST)?;
        let participant = Participant::Device(host);
        let number = state_of(&mut world, host)?.group_state_number;
        let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "goal 2; format 6.1; api.md A.6",
            expected: "the host discards a full group state under the number of the group state it holds that \
                       differs from it, naming CPB_CHECK_CONFLICTING_GROUP_STATE: no CPB_EVENT_GROUP_STATE_ACCEPTED, \
                       its group state stays",
            strength: Strength::Required,
        };
        let observed = format!(
            "group state {number}, held {held}; checks named {checks:?}; events: {}",
            event_kinds(&world, participant, mark)
        );
        let kept = number == held
            && !reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
            && checks.contains(&cpb_check::CPB_CHECK_CONFLICTING_GROUP_STATE);
        if record(&world, claim, &observed, kept)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// An owner request whose content holds a message of a kind format 11.3 does not name, or two
/// owner request authorizations, is malformed: the host discards it. An honest request with one
/// authorization after them it answers.
/// Requirement: R-065
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_owner_requests_with_a_message_of_another_kind_or_two_authorizations() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::host_discards_owner_requests_with_a_message_of_another_kind_or_two_authorizations";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let host = group.host.device;
        let announcement = latest_announcement(&world, host).ok_or("the host announced no session")?;
        let expected = "the host discards an owner request with a message of another kind, or with more than one \
                        owner request authorization: CPB_STATUS_DISCARDED, the log names CPB_CHECK_OWNER_REQUEST, \
                        nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-065"], "format 11.3, 3.5; api.md A.6", expected);
        for (what, messages, authorizations) in [
            ("a session announcement among its messages", vec![json::hex(&announcement)], 0),
            ("two authorizations", Vec::new(), TWO_AUTHORIZATIONS),
        ] {
            let request = owner_request(&world, &captured, &owner, &group, messages, authorizations)?;
            if !discards_naming(&mut world, claim, host, OWNER_ADDRESS, request, cpb_check::CPB_CHECK_OWNER_REQUEST)? {
                failed.push(format!("R-065 {suite:?}: an owner request with {what} was not discarded"));
            }
        }
        let request = owner_request(&world, &captured, &owner, &group, Vec::new(), ONE_AUTHORIZATION)?;
        let mark = world.mark();
        let participant = Participant::Device(host);
        let call = world.inject(participant, OWNER_ADDRESS, request)?;
        let responses = world
            .sent_since(participant, mark)
            .iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE))
            .count();
        step(
            &world,
            TEST,
            "format 11.3, 11.4, C.3",
            "the host takes an honest owner request with one authorization, CPB_STATUS_OK, and answers it with one \
             host response",
            &format!("{} returned {:?}; host responses sent {responses}", call.function, call.status),
            call.is_ok() && responses == ONE_HOST_RESPONSE,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member takes a group state certificate of the group state it holds only under a higher
/// host number, or under the same one with the same hash while it has taken none in its session: a
/// certificate that would swap the one it took under the same number, or one under a lower
/// number, it does not take, nor its suspensions, in the session that took one and after a restart;
/// in a group state update packet such a certificate is neither an error nor a second acceptance.
/// A captured host's next certificate, which suspends another group member, it takes; after the
/// restart, the certificate the host issued last it takes again (format 6.7, 9.6, 9.7).
/// Requirement: R-018
/// Requirement: R-019
/// Requirement: R-055
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_no_certificate_that_swaps_another_under_its_host_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::member_takes_no_certificate_that_swaps_another_under_its_host_number";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        let (Some(member), Some(other)) = (group.members.first(), group.members.get(1)) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let (device, reference) = (member.device, member.reference.clone());
        let suspended = json::object([("lines", Value::Array(vec![Value::Number(i128::from(member.line))]))]);
        let other_suspended = json::object([("lines", Value::Array(vec![Value::Number(i128::from(other.line))]))]);
        let host_number = state_of(&mut world, device)?.host_number;
        let expected = "a group member takes no group state certificate under the host number of the one it took with \
                        another hash, nor one under a lower number, nor applies its suspensions: nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &["R-018", "R-019"], "format 6.7, 9.6", expected);
        refuse_certificates(
            &mut world,
            &captured,
            &host,
            device,
            &reference,
            host_number,
            &suspended,
            claim,
            &mut failed,
        )?;
        let expected = "a group member takes nothing from a group state update packet of the group state it holds \
                        whose group state certificate swaps the one it took: no error, no second acceptance";
        let claim = discard_claim(TEST, &["R-055", "R-018"], "format 9.7, 6.7", expected);
        let certificate_changes =
            json::object([("host_number", Value::Number(i128::from(host_number))), ("suspended", suspended.clone())]);
        let held = state_of(&mut world, device)?.group_state_number;
        let packet =
            update_packet(&mut world, &captured, &host, &reference, json::object([]), certificate_changes, held)?;
        if !takes_nothing(&mut world, claim, device, &host.address, packet)? {
            failed.push(format!("R-055 {suite:?}: the swapping certificate in an update packet changed something"));
        }

        let mark = world.mark();
        captured.command(
            &mut world,
            &host,
            "certify",
            [("changes", json::object([("suspended", other_suspended)]))],
        )?;
        settle_network(&mut world, TEST)?;
        let next_number = state_of(&mut world, device)?.host_number;
        let participant = Participant::Device(device);
        step(
            &world,
            TEST,
            "format 6.7, 9.6; api.md A.2",
            "a group member takes the next group state certificate of its host, under a higher host number, with the \
             suspension of another group member in it: CPB_EVENT_SUSPENSION_CHANGED",
            &format!(
                "host number {next_number}, before {host_number}; events: {}",
                event_kinds(&world, participant, mark)
            ),
            next_number > host_number
                && reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED),
        )?;
        restart_without_certificate(&mut world, TEST, &captured, &host, device)?;
        let claim = Claim {
            expected: "in a session that has taken no group state certificate, a group member takes none \
                                       under the host number of the one it holds with another hash, nor one under a \
                                       lower number: nothing sent, stored or reported",
            ..claim
        };
        refuse_certificates(
            &mut world,
            &captured,
            &host,
            device,
            &reference,
            next_number,
            &suspended,
            claim,
            &mut failed,
        )?;
        let mark = world.mark();
        let packet = sealed(
            &mut world,
            &captured,
            &host,
            &reference,
            Content::honest("CertificatePacketContent", json::object([])),
        )?;
        world.inject(Participant::Device(device), &host.address, packet)?;
        step(
            &world,
            TEST,
            "format 6.7, 9.6; api.md A.2",
            "a group member takes, in a new session, the group state certificate it held under the same host number \
             and hash: it reports CPB_EVENT_READY",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_READY),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member discards a host line whose host line is not at the host's index, or whose
/// inclusion proof does not lead to the root of its group state; one whose group state the group
/// owner did not sign; and one that gives, in place of its own line, a proof that another key is
/// absent. The honest host line after them it takes (format 7.4).
/// Requirement: R-026
/// Requirement: R-030
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_host_lines_whose_host_line_proof_fails() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_discards_host_lines_whose_host_line_proof_fails";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        next_group_state(&mut world, TEST, &group)?;
        let expected = "a group member discards a host line whose host line is not at group_state.host, or whose \
                        inclusion proof does not lead to group_state.root: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &["R-026", "R-030"], "format 7.4, 6.2", expected);
        let proofs = [
            json::object([("line_index", Value::Number(LINE_OF_THE_FIRST_MEMBER))]),
            json::object([("path", Value::Array(vec![flip()]))]),
        ];
        for proof in proofs {
            let changes = json::object([("host_line", json::object([("proof", proof)]))]);
            let message = host_line(&mut world, &captured, &host, &reference, changes)?;
            if !discards(&mut world, claim, device, &host.address, message)? {
                failed.push(format!("R-030 {suite:?}: a host line with a failing host line proof was not discarded"));
            }
        }
        let unsigned = json::object([("group_state", json::object([("owner_signature", flip())]))]);
        let message = host_line(&mut world, &captured, &host, &reference, unsigned)?;
        let expected = "a group member discards a host line whose group state the group owner did not sign: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.4, 6.2", expected);
        if !discards(&mut world, claim, device, &host.address, message)? {
            failed.push(format!("{suite:?}: a host line whose group state the owner did not sign was not discarded"));
        }
        let mut outsider = reference.clone();
        if let Some(first) = outsider.first_mut() {
            *first ^= u8::MAX;
        }
        let result = captured.command(
            &mut world,
            &host,
            "host_line",
            [("peer", json::hex(&reference)), ("changes", json::object([])), ("absent", json::hex(&outsider))],
        )?;
        let expected = "a group member that holds a line in the group state discards a host line that gives no own \
                        line and, in its place, a proof that another key is absent, which does not prove its own key \
                        absent: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 7.4, 6.2", expected);
        if !discards(&mut world, claim, device, &host.address, bytes_of(&result, "bytes")?)? {
            failed.push(format!("{suite:?}: a host line with a proof of absence of another key was not discarded"));
        }
        let message = host_line(&mut world, &captured, &host, &reference, json::object([]))?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, message)?;
        step(
            &world,
            TEST,
            "format 7.4, 9.7",
            "a group member takes the honest host line of a later group state: it reports CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The signature of the group owner over a group state covers the Group, in the signature content
/// and in the group state itself (format 3.4, 6.2). A captured host gives a member a later group state,
/// in a `HostLine` and in a group state update packet, that differs from the honest one in the
/// signature alone: the key of the group owner made it for a Group of another epoch, with another
/// next owner key hash, or with another owner key. The member discards each naming
/// `CPB_CHECK_SIGNATURE`; the honest `HostLine` it then takes.
///
/// Requirement: R-026
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_no_group_state_signed_for_another_group() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_takes_no_group_state_signed_for_another_group";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host, owner) = owner_held_group_of_a_captured_host(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let reference = world.key_reference_of(device)?;
        let held = state_of(&mut world, device)?;
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        next_group_state(&mut world, TEST, &group)?;
        let next_epoch = Value::Number(i128::from(held.epoch).saturating_add(1));
        for (what, group_changes) in [
            ("another epoch", json::object([("epoch", next_epoch)])),
            ("another next owner key hash", json::object([("next_owner_key_hash", flip())])),
            ("another owner key", json::object([("owner_key", flip())])),
        ] {
            for in_context_alone in [true, false] {
                let signature =
                    captured.owner_signature_of_state(&owner, &host, group_changes.clone(), in_context_alone)?;
                let changes =
                    json::object([("group_state", json::object([("owner_signature", bytes_change(&signature))]))]);
                let line = host_line(&mut world, &captured, &host, &reference, changes.clone())?;
                let request = [
                    ("peer", json::hex(&reference)),
                    ("held_number", Value::Number(i128::from(held.group_state_number))),
                    ("changes", changes),
                ];
                let (sealed, _) = captured.quietly(&mut world, &host, "update_to", request)?;
                for (carrier, message) in
                    [("a HostLine", line), ("a group state update packet", bytes_of(&sealed, "packet")?)]
                {
                    let expected = format!(
                        "a group member discards {carrier} of its host with a later group state that the group owner's \
                         key signed for {what}, right in every other field: CPB_STATUS_DISCARDED, the log names \
                         CPB_CHECK_SIGNATURE, nothing sent, stored or reported"
                    );
                    let claim = discard_claim(TEST, &["R-026", "R-054"], "format 3.4, 6.2, 7.4, 9.7", &expected);
                    let check = cpb_check::CPB_CHECK_SIGNATURE;
                    if !discards_naming(&mut world, claim, device, &host.address, message, check)? {
                        failed.push(format!(
                            "{suite:?}: {carrier} signed for {what} (in the context alone: {in_context_alone}) was not \
                             discarded under its signature"
                        ));
                    }
                }
            }
        }
        let honest = host_line(&mut world, &captured, &host, &reference, json::object([]))?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, honest)?;
        step(
            &world,
            TEST,
            "format 7.4",
            "the group member takes the honest HostLine of that group state: CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves a next group state without a device that is bootstrapped and not yet
/// admitted. The captured host gives the device that group state all the same, in a group state update
/// packet and in a `HostLine`, each with the proof that the key of the device is absent: the device,
/// which no group state has named, discards both, is not removed, and takes the group state that names
/// it after (format 7.4, 9.7).
///
/// Requirement: R-052
/// Requirement: T-025
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_shown_its_absence_waits_to_be_named() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::a_bootstrapped_device_shown_its_absence_waits_to_be_named";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, NEW_DEVICE_NAME)?;
        next_group_state(&mut world, TEST, &group)?;
        let reference = world.key_reference_of(device)?;
        let packet = update_packet(&mut world, &captured, &host, &reference, json::object([]), json::object([]), 0)?;
        let line = host_line(&mut world, &captured, &host, &reference, json::object([]))?;
        for (what, message) in [("group state update packet", packet), ("HostLine", line)] {
            let expected = format!(
                "a bootstrapped device that no group state has named discards a {what} of a later group state whose \
                 own_absence shows its key absent, and is not removed: CPB_STATUS_DISCARDED, nothing sent, stored \
                 or reported"
            );
            let claim = discard_claim(TEST, &["R-052", "T-025"], "format 9.7, 7.4, C.3", &expected);
            if !discards(&mut world, claim, device, &host.address, message)? {
                failed.push(format!("R-052 {suite:?}: the {what} that shows its key absent changed something"));
            }
        }
        let mark = world.mark();
        approve_held_devices(&mut world, TEST, &mut group)?;
        let after = state_of(&mut world, device)?;
        let claim = Claim {
            test: TEST,
            requirements: &["R-052"],
            section: "format 9.7, 9.9",
            expected: "the device then takes the group state that names it and is a group member: \
                       CPB_EVENT_GROUP_STATE_ACCEPTED",
            strength: Strength::Required,
        };
        let observed =
            format!("role {:?}; events: {}", after.role, event_kinds(&world, Participant::Device(device), mark));
        let named = after.role == cpb_role::CPB_ROLE_MEMBER
            && reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        if record(&world, claim, &observed, named)? == Outcome::Failed {
            failed.push(format!("R-052 {suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapped device discards a group state update packet whose group state certificate has a
/// malformed suspended set, which it checks only there since it held no line count before; one
/// with neither its line nor a proof of absence; and one whose group name or own name does not
/// hash to the signed value. The honest one it takes; one of a group state earlier than the one it
/// then holds it takes nothing from (format 9.6, 9.7).
/// Requirement: R-050
/// Requirement: R-051
/// Requirement: R-053
/// Requirement: R-056
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_discards_update_packets_that_are_malformed_or_do_not_match() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::new_device_discards_update_packets_that_are_malformed_or_do_not_match";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, NEW_DEVICE_NAME)?;
        captured.set(&mut world, &host, "send_updates", Value::Bool(false))?;
        approve_held_devices(&mut world, TEST, &mut group)?;
        let reference = world.key_reference_of(device)?;
        let malformed_set = json::object([
            ("list", Value::Array(vec![Value::Number(LINE_BEYOND_THE_GROUP)])),
            ("runs", Value::Array(Vec::new())),
            ("bitmap", bytes_change(&[])),
        ]);
        let cases = [
            ("R-050", json::object([]), json::object([("suspended", malformed_set)])),
            ("R-051", json::object([("own_line", Value::Array(Vec::new()))]), json::object([])),
            ("R-053", json::object([("group_name", json::object([("salt", flip())]))]), json::object([])),
            (
                "R-053",
                json::object([(
                    "own_line",
                    Value::Array(vec![json::object([("name", json::object([("salt", flip())]))])]),
                )]),
                json::object([]),
            ),
        ];
        for (row, changes, certificate_changes) in cases {
            let expected = "a bootstrapped device discards a group state update packet whose certificate has a \
                            malformed line set, whose own line and proof of absence are both empty, or whose group \
                            name or own name does not hash to the signed value: CPB_STATUS_DISCARDED, nothing sent, \
                            stored or reported";
            let rows = [row];
            let claim = discard_claim(TEST, &rows, "format 9.6, 9.7, 6.3, 5", expected);
            let packet = update_packet(&mut world, &captured, &host, &reference, changes, certificate_changes, 0)?;
            if !discards(&mut world, claim, device, &host.address, packet)? {
                failed.push(format!("{row} {suite:?}: the changed group state update packet was not discarded"));
            }
        }
        let packet = update_packet(&mut world, &captured, &host, &reference, json::object([]), json::object([]), 0)?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, packet)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 9.7; api.md A.2",
            "a bootstrapped device takes the honest group state update packet that names it: it reports \
             CPB_EVENT_GROUP_STATE_ACCEPTED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
        )?;
        let first = state_of(&mut world, device)?.group_state_number;
        captured.set(&mut world, &host, "send_updates", Value::Bool(true))?;
        next_group_state(&mut world, TEST, &group)?;
        let later = state_of(&mut world, device)?.group_state_number;
        step(
            &world,
            TEST,
            "format 9.6, 9.7",
            "a group member takes the next group state from its host",
            &format!("group state {later}, before {first}"),
            later > first,
        )?;
        let (result, _) = captured.quietly(
            &mut world,
            &host,
            "earlier_update_to",
            [("peer", json::hex(&reference)), ("number", Value::Number(i128::from(first)))],
        )?;
        let expected = "a group member takes nothing from a group state update packet of a group state earlier than \
                        the one it holds: nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-056"], "format 9.7", expected);
        if !takes_nothing(&mut world, claim, device, &host.address, bytes_of(&result, "packet")?)? {
            failed.push(format!("R-056 {suite:?}: the earlier group state update packet changed something"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member discards a data packet whose `end_of_transfer` is neither 0 nor 1 as malformed,
/// and takes the same packet with 1 after it (format 9.5).
/// Requirement: R-048
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_data_packets_with_an_end_of_transfer_beyond_its_values() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::member_discards_data_packets_with_an_end_of_transfer_beyond_its_values";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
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
            "a group member takes a setup packet of a group member its permissions let send to it: it reports \
             CPB_EVENT_TRANSFER_OPENED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
        )?;
        let changes = json::object([("end_of_transfer", Value::Number(END_OF_TRANSFER_BEYOND_ITS_VALUES))]);
        let data = sealed(&mut world, &captured, &sender, &reference, Content::honest("DataPacketContent", changes))?;
        let expected = "a group member discards a data packet whose end_of_transfer is neither 0 nor 1: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-048"], "format 9.5, 3.5", expected);
        if !discards(&mut world, claim, device, &sender.address, data)? {
            failed.push(format!("R-048 {suite:?}: a data packet with end_of_transfer 2 was not discarded"));
        }
        let data =
            sealed(&mut world, &captured, &sender, &reference, Content::honest("DataPacketContent", json::object([])))?;
        let call = world.inject(Participant::Device(device), &sender.address, data)?;
        step_ok(&world, TEST, "format 9.5", call)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Every packet content the message vectors of the suite discard (`vectors/format/`, read as the
/// plaintext of a packet), sealed by a captured group member to a core group member under the pair
/// key of their pipe: the member discards each, its log record naming the check the vector names
/// (format 9.4, 3.5; api.md A.6), and takes an honest setup packet after them. The content is read
/// before any check of the receiver's state, so a content another member may not send is still
/// named by what it breaks of the format.
///
/// Requirement: R-006
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_the_packet_contents_the_vectors_discard() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_discards_the_packet_contents_the_vectors_discard";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        for vector in discarded_vectors(suite, ReadAs::PacketContent)? {
            let packet = sealed_bytes(&mut world, &captured, &sender, &reference, &vector.bytes)?;
            if !discards_as_the_vector_says(&mut world, TEST, device, &sender.address, &vector, packet)? {
                failed.push(format!("{suite:?} {}: not discarded as the vector says", vector.id));
            }
        }
        let setup = sealed(
            &mut world,
            &captured,
            &sender,
            &reference,
            Content::honest("SetupPacketContent", json::object([])),
        )?;
        let call = world.inject(Participant::Device(device), &sender.address, setup)?;
        step_ok(&world, TEST, "format 9.5", call)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Every owner request content the message vectors of the suite discard (`vectors/format/`, the
/// `OwnerRequestContent` cases), sealed by the group owner's key store to the host's session as the
/// content of an owner request: the host discards each, its log record naming
/// `CPB_CHECK_OWNER_REQUEST` (format 11.3; api.md A.6), and answers an honest request after them.
/// Requirement: R-065
/// Requirement: R-006
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_the_owner_request_contents_the_vectors_discard() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::host_discards_the_owner_request_contents_the_vectors_discard";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let host = group.host.device;
        let contents = discarded_vectors(suite, ReadAs::Structure)?
            .into_iter()
            .filter(|vector| vector.type_name.as_deref() == Some(OWNER_REQUEST_CONTENT));
        for vector in contents {
            let announcement = latest_announcement(&world, host).ok_or("the host announced no session")?;
            let request = captured.owner_message(
                &owner,
                "owner_request",
                [
                    ("announcement", json::hex(&announcement)),
                    ("host_key", json::hex(&group.host.key)),
                    ("messages", Value::Array(Vec::new())),
                    ("content", json::hex(&vector.bytes)),
                ],
            )?;
            let expected = format!(
                "{} ({}): the host discards an owner request whose content is this: CPB_STATUS_DISCARDED, the log \
                 names CPB_CHECK_OWNER_REQUEST, nothing sent, stored or reported",
                vector.id, vector.description
            );
            let section = format!("format {}, 11.3; api.md A.6", vector.section);
            let claim = discard_claim(TEST, &["R-065"], &section, &expected);
            if !discards_naming(&mut world, claim, host, OWNER_ADDRESS, request, cpb_check::CPB_CHECK_OWNER_REQUEST)? {
                failed.push(format!("R-065 {suite:?} {}: not discarded naming CPB_CHECK_OWNER_REQUEST", vector.id));
            }
        }
        let request = owner_request(&world, &captured, &owner, &group, Vec::new(), ONE_AUTHORIZATION)?;
        let call = world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
        step_ok(&world, TEST, "format 11.3, 11.4", call)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The vectors of `suite` read as `read_as` that a receiver discards.
fn discarded_vectors(suite: cpb_sys::cpb_cipher_suite, read_as: ReadAs) -> Result<Vec<Vector>, Failure> {
    Ok(vectors::load(suite)?
        .into_iter()
        .filter(|vector| vector.read_as == read_as && matches!(vector.outcome, VectorOutcome::Discard { .. }))
        .collect())
}

/// Gives `device` the packet that holds the content of `vector` and checks that it discards it,
/// naming the check the vector names where it names one.
fn discards_as_the_vector_says(
    world: &mut World,
    test: &str,
    device: usize,
    from_address: &[u8],
    vector: &Vector,
    packet: Vec<u8>,
) -> Result<bool, Failure> {
    let named = match &vector.outcome {
        VectorOutcome::Discard { check: Some(name) } => vectors::check_named(name),
        _ => None,
    };
    let expected = format!(
        "{} ({}): a group member discards a packet that holds this content: CPB_STATUS_DISCARDED, {}nothing sent, \
         stored or reported",
        vector.id,
        vector.description,
        named.and_then(cpb_check::name).map_or_else(String::new, |name| format!("the log names {name}, "))
    );
    let section = format!("format {}, 9.4, 3.5; api.md A.6", vector.section);
    let claim = discard_claim(test, &[], &section, &expected);
    match named {
        Some(check) => discards_naming(world, claim, device, from_address, packet, check),
        None => discards(world, claim, device, from_address, packet),
    }
}

/// A group member takes an update unavailable packet only from the host of the group state it
/// holds: from another group member, under the key of their pipe, it discards it (format 9.8); so
/// too a certificate packet or a group state update packet of another group member, a group state
/// certificate signed by a group member, and a state packet's content in the clear from it.
/// Requirement: R-057
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_update_unavailable_packets_of_another_member() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::member_discards_update_unavailable_packets_of_another_member";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (sender, device, reference) = member_pair(&mut world, TEST, &captured, suite)?;
        let packet = sealed(
            &mut world,
            &captured,
            &sender,
            &reference,
            Content::honest("UpdateUnavailablePacketContent", json::object([])),
        )?;
        let expected = "a group member discards an update unavailable packet of a session that is not the host's: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-057"], "format 9.8, C.3", expected);
        if !discards(&mut world, claim, device, &sender.address, packet)? {
            failed.push(format!("R-057 {suite:?}: an update unavailable packet of a group member was not discarded"));
        }
        let expected = "a group member discards a state packet that does not come under the key of its host's \
                        session: from another group member, with the certificate it holds or one it signed itself, \
                        and in the clear: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 9.4, 9.6, 9.7, 9.8, 6.7", expected);
        let contents = [
            Content::honest("CertificatePacketContent", json::object([])),
            Content::honest("CertificatePacketContent", json::object([])).with_variant(SIGNED_BY_SENDER),
            Content::sample("GroupStateUpdatePacketContent", PAIR),
            Content::honest("UpdateUnavailablePacketContent", json::object([])).with_variant(CLEAR),
            Content::honest("CertificatePacketContent", json::object([])).with_variant(CLEAR),
        ];
        for content in contents {
            let what = format!("{} {}", content.type_name, content.variant);
            let bytes = sealed(&mut world, &captured, &sender, &reference, content)?;
            if !discards(&mut world, claim, device, &sender.address, bytes)? {
                failed.push(format!("{suite:?}: {what} of a group member was not discarded"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member passes on what the host would send another member: the next group state
/// certificate the host issued, and the group state update packet of a later group state. Under the
/// keys of its own pipe with that member they are discarded, though the host signed the one and the
/// owner the other; from the host itself the member takes both (format 9.6, 9.7).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_state_packets_another_member_passes_on() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_discards_state_packets_another_member_passes_on";
    const ONE_MEMBER: usize = 1;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let sender = join_captured_host(&mut world, TEST, &captured, &mut group, &host, "captured member")?;
        let member = group.members.first().ok_or("the group has no member")?.clone();
        start_and_pair(&mut world, TEST, &captured, &sender, &member.reference)?;

        captured.quietly(&mut world, &host, "certify", [])?;
        let certificate = Content::honest("CertificatePacketContent", json::object([]));
        if !takes_only_from_its_host(&mut world, TEST, &captured, [&sender, &host], &member, certificate)? {
            failed.push(format!("{suite:?}: a certificate packet another member passed on was not discarded"));
        }

        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        next_group_state(&mut world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let held = state_of(&mut world, member.device)?.group_state_number;
        let number = json::object([("group_state_number", Value::Number(i128::from(held)))]);
        let update = Content::honest("GroupStateUpdatePacketContent", number);
        if !takes_only_from_its_host(&mut world, TEST, &captured, [&sender, &host], &member, update)? {
            failed.push(format!("{suite:?}: a group state update packet another member passed on was not discarded"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group member discards `content`, which its host makes, from another group member, the first of
/// `senders`, and takes it from the host, the second. Gives whether it discarded it.
fn takes_only_from_its_host(
    world: &mut World,
    test: &str,
    captured: &Captured,
    senders: [&CapturedDevice; 2],
    member: &Member,
    content: Content<'_>,
) -> Result<bool, Failure> {
    let [another, host] = senders;
    let before = state_of(world, member.device)?;
    let passed_on = sealed(world, captured, another, &member.reference, content.clone().made_by(host))?;
    let expected = "a group member discards a newer certificate packet or group state update packet that its host \
                    made for it when another group member passes it on under the key of their own pipe: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 9.4, 9.6, 9.7, 6.7", expected);
    let discarded = discards(world, claim, member.device, &another.address, passed_on)?;
    let type_name = content.type_name;
    let from_the_host = sealed(world, captured, host, &member.reference, content)?;
    world.inject(Participant::Device(member.device), &host.address, from_the_host)?;
    settle_network(world, test)?;
    let after = state_of(world, member.device)?;
    let numbers = |state: &cpb_core_state| (state.group_state_number, state.host_number);
    step(
        world,
        test,
        "format 9.6, 9.7, 6.7",
        "the group member takes the same content from its host: its group state number or its host number moves on",
        &format!("{type_name}: {:?} then {:?}", numbers(&before), numbers(&after)),
        numbers(&after) > numbers(&before),
    )?;
    Ok(discarded)
}

/// A group member discards a packet of its host's session, from the host's address, that only its
/// authentication tag shows to be wrong: its content in the clear, or the right packet with another
/// tag, for a certificate packet with the next group state certificate
/// the host issued and an update unavailable packet (format 9.1, 9.4, 9.6, 9.8). The same certificate
/// packet, sealed under the key of their pipe, it then takes: its host number moves on.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_discards_state_packets_of_its_host_in_the_clear() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_discards_state_packets_of_its_host_in_the_clear";
    const ONE_MEMBER: usize = 1;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = group.members.first().ok_or("the group has no member")?;
        let (device, reference) = (member.device, member.reference.clone());
        let before = state_of(&mut world, device)?.host_number;
        let (_, sealed_certificates) = captured.quietly(&mut world, &host, "certify", [])?;
        let expected = "a group member discards a packet of its host's session whose content is in the clear, or \
                        whose authentication tag is changed, everything else in it being right: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_PACKET_KEY, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 9.1, 9.4, 9.6, 9.8; api.md A.6", expected);
        for type_name in ["CertificatePacketContent", "UpdateUnavailablePacketContent"] {
            for variant in [CLEAR, TAG_CHANGED] {
                let content = Content::honest(type_name, json::object([])).with_variant(variant);
                let bytes = sealed(&mut world, &captured, &host, &reference, content)?;
                let check = cpb_check::CPB_CHECK_PACKET_KEY;
                if !discards_naming(&mut world, claim, device, &host.address, bytes, check)? {
                    failed.push(format!("{suite:?}: {type_name} of its host, {variant}, was not discarded"));
                }
            }
        }
        let mark = world.mark();
        for bytes in sealed_certificates {
            world.inject(Participant::Device(device), &host.address, bytes)?;
        }
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?.host_number;
        step(
            &world,
            TEST,
            "format 9.6, 6.7",
            "the group member takes the next group state certificate sealed under the key of the pipe with its host: \
             its host number moves on",
            &format!(
                "host number {before} then {after}; events: {}",
                event_kinds(&world, Participant::Device(device), mark)
            ),
            after > before,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device takes a bootstrap packet only if the owner signature of its group state verifies
/// over the Group it names (a Group changed after the signature fails it),
/// the host line proof is at the host's index and the host line carries the device key of the
/// bootstrap host announcement; the honest bootstrap packet after them it takes (format 9.9).
/// Requirement: R-058
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_discards_bootstrap_packets_that_do_not_match_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_group_states.rs::new_device_discards_bootstrap_packets_that_do_not_match_the_host";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        captured.set(&mut world, &host, "send_bootstrap", Value::Bool(false))?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let issued = captured.command(&mut world, &host, "issue_code", [])?;
        let call = world.start_bootstrapping(device, &bytes_of(&issued, "code")?, NEW_DEVICE_NAME)?;
        step_ok(&world, TEST, "api.md 7.2, format 8.2", call)?;
        settle_network(&mut world, TEST)?;
        let reference = world.key_reference_of(device)?;
        let expected = "a new device discards a bootstrap packet whose group state the owner did not sign, whose host \
                        line proof is not at group_state.host, or whose host line is not the key of the bootstrap \
                        host announcement: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-058"], "format 9.9", expected);
        let changes = [
            json::object([("group_state", json::object([("owner_signature", flip())]))]),
            json::object([(
                "host_line_proof",
                json::object([("line_index", Value::Number(LINE_OF_THE_FIRST_MEMBER))]),
            )]),
            json::object([("host_line", json::object([("member_key", flip())]))]),
            json::object([("group_state", json::object([("group", json::object([("next_owner_key_hash", flip())]))]))]),
        ];
        for change in changes {
            let content = Content::under("BootstrapPacketContent", BOOTSTRAPPING, change);
            let packet = sealed(&mut world, &captured, &host, &reference, content)?;
            if !discards(&mut world, claim, device, &host.address, packet)? {
                failed.push(format!("R-058 {suite:?}: a changed bootstrap packet was not discarded"));
            }
        }
        let content = Content::under("BootstrapPacketContent", BOOTSTRAPPING, json::object([]));
        let packet = sealed(&mut world, &captured, &host, &reference, content)?;
        let mark = world.mark();
        world.inject(Participant::Device(device), &host.address, packet)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 9.9; api.md A.2",
            "a new device takes the honest bootstrap packet of its host: it reports CPB_EVENT_BOOTSTRAPPED",
            &event_kinds(&world, Participant::Device(device), mark),
            reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "format 9.9, 10.2",
            expected: "the display name a new device proposes travels only inside its sealed bootstrap \
                       acknowledgement: no message on the network carries it in the clear",
            strength: Strength::Required,
        };
        let open = in_the_clear(&world, NEW_DEVICE_NAME);
        if record(&world, claim, &format!("in the clear: {open}"), !open)? == Outcome::Failed {
            failed.push(format!("{suite:?}: the proposed display name went in the clear"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The captured host stops sending group state certificates and the group member loses power and
/// starts again, in a new session: afterwards it is a group member that is not ready.
fn restart_without_certificate(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
) -> Result<(), Failure> {
    captured.set(world, host, "send_certificates", Value::Bool(false))?;
    world.lose_power(device)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    let state = state_of(world, device)?;
    step(
        world,
        test,
        "format 9.5, 9.6; api.md 5.3",
        "a group member restarted in a new session whose host sends no group state certificate shows CPB_ROLE_MEMBER, \
             not ready",
        &format!("role {:?}, ready {}", state.role, state.ready),
        state.role == cpb_role::CPB_ROLE_MEMBER && !state.ready,
    )
}

/// Whether any message the network carried holds `bytes` as they are.
fn in_the_clear(world: &World, bytes: &[u8]) -> bool {
    world.seen.iter().any(|envelope| envelope.bytes.windows(bytes.len()).any(|window| window == bytes))
}

/// Seals to a group member certificate packets it must not take: under `host_number` with the
/// member's line suspended, and under the number below it.
#[expect(clippy::too_many_arguments, reason = "one check of a row: who sends what to whom, under which number")]
fn refuse_certificates(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
    reference: &[u8],
    host_number: u32,
    suspended: &Value,
    claim: Claim<'_>,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    for number in [host_number, host_number.saturating_sub(1)] {
        let changes =
            json::object([("host_number", Value::Number(i128::from(number))), ("suspended", suspended.clone())]);
        let (result, _) =
            captured.quietly(world, host, "certificate_to", [("peer", json::hex(reference)), ("changes", changes)])?;
        if !takes_nothing(world, claim, device, &host.address, bytes_of(&result, "packet")?)? {
            failed.push(format!(
                "{}: a group state certificate under host number {number} changed something",
                claim.requirements.join(", ")
            ));
        }
    }
    Ok(())
}

/// A group state update packet the captured host seals to `peer` with `changes`, whose group state
/// certificate has `certificate_changes`, without sending it.
fn update_packet(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    peer: &[u8],
    changes: Value,
    certificate_changes: Value,
    held: u32,
) -> Result<Vec<u8>, Failure> {
    let (result, _) = captured.quietly(
        world,
        host,
        "update_to",
        [
            ("peer", json::hex(peer)),
            ("changes", changes),
            ("certificate_changes", certificate_changes),
            ("held_number", Value::Number(i128::from(held))),
        ],
    )?;
    Ok(bytes_of(&result, "packet")?)
}

/// A host line the captured host makes for `peer` with `changes`.
fn host_line(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    peer: &[u8],
    changes: Value,
) -> Result<Vec<u8>, Failure> {
    let result = captured.command(world, host, "host_line", [("peer", json::hex(peer)), ("changes", changes)])?;
    Ok(bytes_of(&result, "bytes")?)
}

/// A full group state the key store `owner` signs under `number` with `members`, with
/// `full_changes` made after the signature; the oracle learns that the group owner approved it.
fn full_group_state(
    world: &mut World,
    captured: &Captured,
    owner: &OwnerKeys,
    members: &Value,
    number: u32,
    full_changes: Value,
) -> Result<Vec<u8>, Failure> {
    world.owner_signed_group_state(number);
    captured.owner_message(
        owner,
        "owner_full_group_state",
        [("members", members.clone()), ("number", Value::Number(i128::from(number))), ("full_changes", full_changes)],
    )
}

/// An owner request of the key store `owner` to the session the host of `group` announced last,
/// with `messages` and `authorizations` owner request authorizations after them.
fn owner_request(
    world: &World,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
    messages: Vec<Value>,
    authorizations: i128,
) -> Result<Vec<u8>, Failure> {
    let announcement = latest_announcement(world, group.host.device).ok_or("the host announced no session")?;
    captured.owner_message(
        owner,
        "owner_request",
        [
            ("announcement", json::hex(&announcement)),
            ("host_key", json::hex(&group.host.key)),
            ("messages", Value::Array(messages)),
            ("authorizations", Value::Number(authorizations)),
        ],
    )
}

/// A group member that may send to another but may not be sent to by it, though the two hold a pipe
/// (format 7.2): it discards the setup packet of the other naming `CPB_CHECK_PERMISSION`, which it
/// took before the group owner forbade it, and its own transfer to the other still leaves.
///
/// Requirement: T-057
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_no_transfer_against_a_permission_one_way() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_takes_no_transfer_against_a_permission_one_way";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, 1)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let device = group.members.first().ok_or("the group has no member")?.device;
        let reference = world.key_reference_of(device)?;
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let (call, sender_line) = world.draft_find_member(group.tool, &sender.reference)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let (call, device_line) = world.draft_find_member(group.tool, &reference)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.draft_set_permissions(group.tool, sender_line, device_line, ONE_RECEIVER, false)?;
        step_ok(&world, TEST, "api.md 8, format 6.3", call)?;
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
        start_and_pair(&mut world, TEST, &captured, &sender, &reference)?;
        let content = Content::honest("SetupPacketContent", json::object([]));
        let setup = sealed(&mut world, &captured, &sender, &reference, content)?;
        let expected = "a group member discards the setup packet of a group member whose permissions do not contain \
                        its line index, though it may itself send to that member and holds a pipe with it: \
                        CPB_STATUS_DISCARDED, the log names CPB_CHECK_PERMISSION, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["T-057"], "format 6.3, 7.2, 9.5, C.3; api.md A.6", expected);
        let check = cpb_check::CPB_CHECK_PERMISSION;
        if !discards_naming(&mut world, claim, device, &sender.address, setup, check)? {
            failed.push(format!("{suite:?}: a transfer against a permission one way was taken"));
        }
        let mark = world.mark();
        let (call, _) = world.open_transfer(device, &sender.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
        let packets = world
            .sent_since(Participant::Device(device), mark)
            .iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
            .count();
        step(
            &world,
            TEST,
            "format 6.3, 7.2; api.md 4.4",
            "the same group member opens a transfer to the other: CPB_STATUS_OK and its setup packet is sent",
            &format!("{:?}; packets sent {packets}", call.status),
            call.is_ok() && packets == 1,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A captured group member and a core group member that hold a pipe, each allowed to send to the
/// other: gives the captured member, the core member and its key reference.
fn member_pair(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_sys::cpb_cipher_suite,
) -> Result<(CapturedDevice, usize, Vec<u8>), Failure> {
    let mut group = group_with_members(world, test, suite, 1)?;
    let sender = join(world, test, captured, &mut group, "captured member")?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let reference = world.key_reference_of(device)?;
    start_and_pair(world, test, captured, &sender, &reference)?;
    Ok((sender, device, reference))
}

/// A group member takes its removal only from a group state the group owner signed: a host line
/// whose group state no longer names it, with the proof that its key is absent, changes nothing
/// while the owner signature of that group state does not verify; with the signature it stops as a
/// removed device, for good (format 6.8, 7.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn member_takes_its_removal_only_under_the_owner_signature() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_group_states.rs::member_takes_its_removal_only_under_the_owner_signature";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, 1)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        remove_member(&mut world, TEST, &mut group, &member)?;
        let unsigned = json::object([("group_state", json::object([("owner_signature", flip())]))]);
        let message = host_line(&mut world, &captured, &host, &member.reference, unsigned)?;
        let expected = "a group member discards a host line whose group state does not name it when the owner \
                        signature of that group state does not verify: CPB_STATUS_DISCARDED, nothing sent, stored \
                        or reported";
        let claim = discard_claim(TEST, &[], "format 6.8, 7.4", expected);
        if !discards(&mut world, claim, member.device, &host.address, message)? {
            failed.push(format!("{suite:?}: a removal under a broken owner signature was taken"));
        }
        let message = host_line(&mut world, &captured, &host, &member.reference, json::object([]))?;
        let mark = world.mark();
        world.inject(Participant::Device(member.device), &host.address, message)?;
        settle_network(&mut world, TEST)?;
        let (reason, kept) = (cpb_stop_reason::CPB_STOP_REMOVED, cpb_record_kind::CPB_RECORD_REMOVED);
        stops_for_good(&mut world, TEST, member.device, mark, reason, kept)?;
    }
    fail_if_any(TEST, SEED, &failed)
}
