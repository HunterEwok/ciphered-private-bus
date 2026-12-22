// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The exchange between the group owner's tool and the host (format 11.1, 11.3, 11.4) with a captured
//! side: a captured host announces a session its signature does not cover and answers the core tool
//! with host responses keyed otherwise than the format says or with admission requests it did not
//! sign; the group owner's key store sends a core host requests whose authorization does not verify
//! or whose secret is not encapsulated to the host's session. The core takes nothing of each; the
//! honest exchange after them gives the admission requests.
//! `tests/model.toml` names the variants of the keys model each test checks.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, OwnerKeys, bootstrap_captured, bootstrap_with_captured_code, bytes_of, captured_host_group, flip,
    latest_announcement, owner_held_group, supported_suites,
};
use cpb_conformance::group::{Group, new_device, settle_network, state_of, step, step_ok};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{admission_requests_given, deliver_holding, is_of_the_bootstrapping, required};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status, cpb_tool_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0052_4551_5545_5354;
/// The transport address the owner requests come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The host responses a captured host makes otherwise than the format says
/// (`tools/cpb_device/device.py`) and the tool discards whole: the key without the secret exported
/// from the request, the keys of the request before under the reference of this one, and one byte
/// beyond the last field of the content.
const RESPONSES_THAT_DO_NOT_OPEN: [(&str, &[&str]); 3] =
    [("response_not_exported", &["R-067"]), ("response_other_request", &["R-067"]), ("response_tail", &["R-006"])];
/// A host response that opens, with the host signature of each of its admission requests broken.
const ADMISSION_REQUESTS_UNSIGNED: (&str, &[&str]) = ("admission_unsigned", &["R-067"]);
/// One owner request authorization.
const ONE_AUTHORIZATION: i128 = 1;
/// No owner request authorization: the host gives no admission request.
const NO_AUTHORIZATION: i128 = 0;
/// The display names two new devices propose.
const FIRST_NAME: &[u8] = b"first device";
/// See `FIRST_NAME`.
const SECOND_NAME: &[u8] = b"second device";

/// Gives the tool `bytes` and records whether it discarded them and took nothing:
/// `cpb_tool_receive` returns `CPB_STATUS_DISCARDED`, the tool sends nothing, reports no event and
/// its records stay as they were (format 3.5).
fn tool_discards(
    world: &mut World,
    claim: Claim<'_>,
    tool: usize,
    from_address: &[u8],
    bytes: Vec<u8>,
) -> Result<bool, Failure> {
    let participant = Participant::Tool(tool);
    let records_of = |world: &World| -> Result<Vec<(RecordName, Record)>, Failure> {
        let holder = world.tools.get(tool).ok_or("no such tool")?;
        Ok(holder.store.records().map(|(name, record)| (*name, record.clone())).collect())
    };
    let before = records_of(world)?;
    let mark = world.mark();
    let call = world.inject(participant, from_address, bytes)?;
    let unchanged = records_of(world)? == before;
    let sent = world.sent_since(participant, mark).len();
    let events: Vec<_> = world.tool_events_since(participant, mark).iter().map(|event| event.kind).collect();
    let observed = format!("{:?}; {sent} messages, events {events:?}, records as they were: {unchanged}", call.status);
    let held = call.status == cpb_status::CPB_STATUS_DISCARDED && sent == 0 && events.is_empty() && unchanged;
    Ok(record(world, claim, &observed, held)? == Outcome::Passed)
}

/// The tool asks the host for its admission requests and the network settles; gives how many the
/// tool reported.
fn ask_for_admission_requests(world: &mut World, test: &str, tool: usize) -> Result<usize, Failure> {
    let mark = world.mark();
    let call = world.request_admission_requests(tool)?;
    if !call.is_ok() {
        return Err(Failure::from(format!("cpb_tool_request_admission_requests gave {:?}", call.status)));
    }
    settle_network(world, test)?;
    Ok(admission_requests_given(world, tool, mark).len())
}

/// A cipher suite of the format other than `suite`.
fn other_suite(suite: cpb_cipher_suite) -> cpb_cipher_suite {
    let first = cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING;
    if suite == first { cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING } else { first }
}

/// The core tool takes a session of the host only from an announcement whose signature verifies,
/// opens a host response only with the keys of the request it answers, derived from the secret that
/// request exported, and takes an admission request only under the host's signature (format 11.1,
/// 11.4). It takes nothing of a content with bytes beyond its last field (format 3.5), nor an admission
/// request the host signed for another cipher suite, another Group or another host. After a forged
/// announcement and all such responses it still holds its request to the host's real session, and the
/// honest response gives it the admission request.
///
/// Requirement: R-006
/// Requirement: R-067
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn tool_takes_only_what_the_host_session_signs_and_seals() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_owner_requests.rs::tool_takes_only_what_the_host_session_signs_and_seals";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"new device")?;
        let forged = captured.command(
            &mut world,
            &host,
            "announcement",
            [
                ("fresh_session_key", Value::Bool(true)),
                ("signed_changes", json::object([("device_signature", flip())])),
            ],
        )?;
        let expected = "the tool discards a session announcement whose signature does not verify with the host's \
                        key: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = required(TEST, &[], "format 11.1, 7.1", expected);
        if !tool_discards(&mut world, claim, group.tool, &host.address, bytes_of(&forged, "bytes")?)? {
            failed.push(format!("{suite:?}: an announcement of the host that does not verify was not discarded"));
        }
        for (variant, requirements) in RESPONSES_THAT_DO_NOT_OPEN {
            captured.set(&mut world, &host, "response_variant", Value::Text(variant.to_owned()))?;
            let call = world.request_admission_requests(group.tool)?;
            step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
            let is_response = |envelope: &Envelope| {
                message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE)
            };
            let response = deliver_holding(&mut world, is_response)?.pop().ok_or("the host sent no response")?;
            let expected = "the tool discards a host response keyed without the secret its request exported or with \
                            the keys of another request, or whose content has a byte beyond its last field: \
                            CPB_STATUS_DISCARDED, nothing sent, stored or reported, no \
                            CPB_TOOL_EVENT_REQUEST_ANSWERED";
            let claim = required(TEST, requirements, "format 11.4, 3.5", expected);
            if !tool_discards(&mut world, claim, group.tool, &host.address, response.bytes)? {
                failed.push(format!("{suite:?}: a host response of the variant {variant} was not discarded"));
            }
        }
        let (variant, requirements) = ADMISSION_REQUESTS_UNSIGNED;
        captured.set(&mut world, &host, "response_variant", Value::Text(variant.to_owned()))?;
        let reported = ask_for_admission_requests(&mut world, TEST, group.tool)?;
        let claim = Claim {
            test: TEST,
            requirements,
            section: "format 11.4, 3.5",
            expected: "the tool takes no admission request whose host signature does not verify: no \
                       CPB_TOOL_EVENT_ADMISSION_REQUEST",
            strength: Strength::Required,
        };
        let observed = format!("{variant}: {reported} admission requests reported");
        if record(&world, claim, &observed, reported == 0)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        captured.set(&mut world, &host, "response_variant", Value::Text(String::new()))?;
        let later_epoch = world.group_of_tool(group.tool)?.epoch.saturating_add(1);
        for (what, changes) in [
            ("another cipher suite", json::object([("cipher_suite", Value::Number(i128::from(other_suite(suite).0)))])),
            (
                "the Group of another epoch",
                json::object([("group", json::object([("epoch", Value::Number(i128::from(later_epoch)))]))]),
            ),
            ("another owner key", json::object([("group", json::object([("owner_key", flip())]))])),
            ("another host", json::object([("host", flip())])),
        ] {
            let message_changes = json::object([("AdmissionRequest", json::object([("changes", changes)]))]);
            captured.set(&mut world, &host, "message_changes", message_changes)?;
            let reported = ask_for_admission_requests(&mut world, TEST, group.tool)?;
            let claim = Claim {
                test: TEST,
                requirements: &["R-067"],
                section: "format 11.4",
                expected: "the tool discards an admission request whose cipher suite, Group or host is not that of \
                           its request, though the host signed it: no CPB_TOOL_EVENT_ADMISSION_REQUEST",
                strength: Strength::Required,
            };
            let observed = format!("for {what}: {reported} admission requests reported");
            if record(&world, claim, &observed, reported == 0)? == Outcome::Failed {
                failed.push(format!("R-067 {suite:?}: {observed}"));
            }
        }
        captured.set(&mut world, &host, "message_changes", json::object([]))?;
        let reported = ask_for_admission_requests(&mut world, TEST, group.tool)?;
        step(
            &world,
            TEST,
            "format 11.1, 11.3, 11.4; api.md 8",
            "after an announcement of the host its signature does not cover, the tool still seals its request to \
             the host's real session, and the honest response gives it the admission request: \
             CPB_TOOL_EVENT_ADMISSION_REQUEST",
            &format!("{reported} admission requests reported"),
            reported > 0,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A core host puts its admission requests into a host response only when the request carries an
/// authorization whose owner signature verifies and which names this host, its session and this
/// request, and discards a request whose secret is not encapsulated to its session (format 11.3,
/// 11.4); the honest authorized request gets them.
///
/// Requirement: R-066
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_answers_admission_requests_only_to_the_owner_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_owner_requests.rs::host_answers_admission_requests_only_to_the_owner_key";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        bootstrap_captured(&mut world, TEST, &captured, &group, "new device")?;
        let host = group.host.device;
        for (what, stage, field) in [
            ("whose owner signature does not verify", "authorization_changes", "owner_signature"),
            ("signed for another host", "authorization_fields", "recipient"),
            ("signed for another session of the host", "authorization_fields", "recipient_session"),
            ("signed for another request", "authorization_fields", "request_ref"),
        ] {
            let changes = json::object([(field, flip())]);
            let mark = world.mark();
            let held = answer_count(&mut world, &captured, &owner, host, [(stage, changes)])?;
            let checks: Vec<cpb_check> =
                world.logs_since(Participant::Device(host), mark).iter().map(|log| log.check).collect();
            let claim = Claim {
                test: TEST,
                requirements: &["R-066"],
                section: "format 11.3, 11.4; api.md 7.1",
                expected: "the host discards an authorization that does not verify with the owner key of its epoch, \
                           naming CPB_CHECK_OWNER_REQUEST, and one that verifies and names another recipient, \
                           session or request, and answers the request with an empty list of admission requests",
                strength: Strength::Required,
            };
            let observed =
                format!("an authorization {what}: {held:?} admission requests in the response; checks {checks:?}");
            // The interface names the check only for a signature that does not verify (api.md 7.1).
            let named = field != "owner_signature" || checks.contains(&cpb_check::CPB_CHECK_OWNER_REQUEST);
            if record(&world, claim, &observed, held == Some(0) && named)? == Outcome::Failed {
                failed.push(format!("R-066 {suite:?}: {observed}"));
            }
        }
        let announcement = latest_announcement(&world, host).ok_or("the host announced no session")?;
        let fields = [
            ("announcement", json::hex(&announcement)),
            ("host_key", json::hex(&group.host.key)),
            ("messages", Value::Array(Vec::new())),
            ("authorizations", Value::Number(ONE_AUTHORIZATION)),
            ("to_another_key", Value::Bool(true)),
        ];
        let request = captured.owner_message(&owner, "owner_request", fields)?;
        let expected = "a host discards an owner request whose secret is not encapsulated to its session: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 11.3", expected);
        if !discards(&mut world, claim, host, OWNER_ADDRESS, request)? {
            failed.push(format!("{suite:?}: a request sealed to another key was taken"));
        }
        let held = answer_count(&mut world, &captured, &owner, host, [])?;
        step(
            &world,
            TEST,
            "format 11.3, 11.4; api.md 8",
            "the host answers the honest authorized request with the admission request it holds",
            &format!("{held:?} admission requests in the response"),
            held.is_some_and(|count| count > 0),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The tool takes one host response to each of its requests: after it the keys of the request are
/// gone (format 11.4). Given the response once more, and then another honest response of the host to
/// the same request with the admission request of another device, it reports nothing of either; what
/// the first one carried it reported once.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn tool_takes_one_response_to_a_request() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_owner_requests.rs::tool_takes_one_response_to_a_request";
    let is_response =
        |envelope: &Envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE);
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let tool = Participant::Tool(group.tool);
        let first = new_device(&mut world, TEST, "first device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, first, FIRST_NAME)?;
        let mark = world.mark();
        let call = world.request_admission_requests(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
        let request = world
            .sent_since(tool, mark)
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_OWNER_REQUEST))
            .cloned()
            .ok_or("the tool sent no owner request")?;
        let response = deliver_holding(&mut world, is_response)?.pop().ok_or("the host sent no response")?;
        let second = new_device(&mut world, TEST, "second device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, second, SECOND_NAME)?;
        world.inject(Participant::Captured(host.position), &request.from_address, request.bytes)?;
        let another = deliver_holding(&mut world, is_response)?.pop().ok_or("the host sent no second response")?;
        let mark = world.mark();
        world.inject(tool, &host.address, response.bytes.clone())?;
        settle_network(&mut world, TEST)?;
        let given = admission_requests_given(&world, group.tool, mark);
        let of_the_first = match given.as_slice() {
            [only] => is_of_the_bootstrapping(&mut world, only, first, FIRST_NAME)?,
            _ => false,
        };
        step(
            &world,
            TEST,
            "format 11.4; api.md A.4",
            "the tool reports the admission request the host response carries: CPB_TOOL_EVENT_ADMISSION_REQUEST once",
            &format!("{given:?}"),
            of_the_first,
        )?;
        let expected = "the tool discards a host response to a request already answered, the same one again and \
                        another honest one with another admission request: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = required(TEST, &[], "format 11.4, 3.5", expected);
        for (what, bytes) in [("the response it took", response.bytes), ("another response", another.bytes)] {
            if !tool_discards(&mut world, claim, group.tool, &host.address, bytes)? {
                failed.push(format!("{suite:?}: {what} to the answered request was not discarded"));
            }
        }
        let reported = ask_for_admission_requests(&mut world, TEST, group.tool)?;
        step(
            &world,
            TEST,
            "format 11.3, 11.4; api.md 8",
            "the tool still takes the response to its next request",
            &format!("{reported} admission requests reported"),
            world
                .tool_events_since(tool, mark)
                .iter()
                .any(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED.0),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The Group of an admission request is the one of the owner request it answers (format 11.4). To a
/// request that itself carries an owner key update and a group state of the next epoch, the host
/// gives the admission request it holds in the Group of the epoch it was asked in; the admission
/// request of a device bootstrapped before a further update, which the host takes without giving it,
/// is in the Group of the epoch after it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_admission_request_is_in_the_group_of_the_request_it_answers() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_owner_requests.rs::an_admission_request_is_in_the_group_of_the_request_it_answers";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let asked = Asked { captured: &captured, owner: &owner, group: &group };
        bootstrap_captured(&mut world, TEST, &captured, &group, "device before the first update")?;
        let first = epoch_of(&mut world, &group)?;
        let with_the_update = asked.moving_request(&mut world, ONE_AUTHORIZATION)?;
        let second = epoch_of(&mut world, &group)?;
        bootstrap_captured(&mut world, TEST, &captured, &group, "device before the second update")?;
        let without_an_authorization = asked.moving_request(&mut world, NO_AUTHORIZATION)?;
        let third = epoch_of(&mut world, &group)?;
        settle_network(&mut world, TEST)?;
        let after_the_update = asked.request(&mut world, Vec::new(), ONE_AUTHORIZATION, false)?;
        step(
            &world,
            TEST,
            "format 6.5, 11.3; api.md A.2",
            "the host moves to the next epoch with each request that carries an owner key update and a group state",
            &format!("epochs {first}, {second}, {third}"),
            second == first + 1 && third == second + 1,
        )?;
        let claim = required(
            TEST,
            &[],
            "format 8.5, 11.3, 11.4",
            "the host gives the admission request it holds in the Group of the request it answers: the epoch before the \
             owner key update to the request that carries the update, the epoch after it to a later request; to a \
             request without an authorization it gives none and keeps what it holds",
        );
        let observed = format!(
            "epochs of the admission requests: with the update from epoch {first} {with_the_update:?}; with the update \
             from epoch {second}, not authorized, {without_an_authorization:?}; in epoch {third} {after_the_update:?}"
        );
        let held = with_the_update == [first]
            && without_an_authorization.is_empty()
            && after_the_update.contains(&third)
            && after_the_update.iter().all(|epoch| *epoch == third);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The epoch the host of `group` is in.
fn epoch_of(world: &mut World, group: &Group) -> Result<i128, Failure> {
    Ok(i128::from(state_of(world, group.host.device)?.epoch))
}

/// The key store of a group owner and the core host it sends requests to.
struct Asked<'a> {
    captured: &'a Captured,
    owner: &'a OwnerKeys,
    group: &'a Group,
}

impl Asked<'_> {
    /// The host takes a request with `messages` to its last session, of the Group the key store holds
    /// or of the one before; gives the epoch of the Group of each admission request in the response.
    fn request(
        &self,
        world: &mut World,
        messages: Vec<Value>,
        authorizations: i128,
        in_previous_epoch: bool,
    ) -> Result<Vec<i128>, Failure> {
        let host = Participant::Device(self.group.host.device);
        let announcement = latest_announcement(world, self.group.host.device).ok_or("the host announced no session")?;
        let fields = [
            ("announcement", json::hex(&announcement)),
            ("host_key", json::hex(&self.group.host.key)),
            ("messages", Value::Array(messages)),
            ("authorizations", Value::Number(authorizations)),
            ("in_previous_epoch", Value::Bool(in_previous_epoch)),
        ];
        let request = self.captured.owner_message(self.owner, "owner_request", fields)?;
        let mark = world.mark();
        world.inject(host, OWNER_ADDRESS, request)?;
        let response = world
            .sent_since(host, mark)
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE))
            .map(|envelope| envelope.bytes.clone())
            .ok_or("the host sent no response")?;
        self.captured.owner_admission_epochs(self.owner, &response)
    }

    /// As `request`, with the owner key update of the epoch the host is in and the first group state of
    /// the next one, which names the host alone.
    fn moving_request(&self, world: &mut World, authorizations: i128) -> Result<Vec<i128>, Failure> {
        let number = state_of(world, self.group.host.device)?.group_state_number.saturating_add(1);
        let update = self.captured.owner_message(self.owner, "owner_key_update", [("advance", Value::Bool(true))])?;
        world.owner_signed_group_state(number);
        let host_alone =
            json::object([("key", json::hex(&self.group.host.key)), ("name", json::hex(&self.group.host.name))]);
        let fields = [("members", Value::Array(vec![host_alone])), ("number", Value::Number(i128::from(number)))];
        let state = self.captured.owner_message(self.owner, "owner_full_group_state", fields)?;
        self.request(world, vec![json::hex(&update), json::hex(&state)], authorizations, true)
    }
}

/// The key store sends the host an authorized request with `fields` to its last session; gives how
/// many admission requests the host response carries, or nothing when the host sent none.
fn answer_count<'a>(
    world: &mut World,
    captured: &Captured,
    owner: &OwnerKeys,
    host: usize,
    fields: impl IntoIterator<Item = (&'a str, Value)>,
) -> Result<Option<i128>, Failure> {
    let announcement = latest_announcement(world, host).ok_or("the host announced no session")?;
    let host_key = world.device_key(host)?;
    let mut request_fields = vec![
        ("announcement", json::hex(&announcement)),
        ("host_key", json::hex(&host_key)),
        ("messages", Value::Array(Vec::new())),
        ("authorizations", Value::Number(ONE_AUTHORIZATION)),
    ];
    request_fields.extend(fields);
    let request = captured.owner_message(owner, "owner_request", request_fields)?;
    let mark = world.mark();
    world.inject(Participant::Device(host), OWNER_ADDRESS, request)?;
    let response = world
        .sent_since(Participant::Device(host), mark)
        .iter()
        .find(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE))
        .map(|envelope| envelope.bytes.clone());
    match response {
        Some(bytes) => Ok(Some(captured.owner_admission_count(owner, &bytes)?)),
        None => Ok(None),
    }
}
