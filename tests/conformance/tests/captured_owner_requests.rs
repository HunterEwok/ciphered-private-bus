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
use cpb_conformance::group::{new_device, settle_network, step};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_tool_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0052_4551_5545_5354;
/// The transport address the owner requests come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The host responses a captured host makes otherwise than the format says
/// (`tools/cpb_device/device.py`), each with the reason the tool takes nothing of it: the key without
/// the secret exported from the request, the keys of the request before under the reference of this
/// one, the admission requests with their host signature broken, and one byte beyond the last field of
/// the content.
const RESPONSE_VARIANTS: [(&str, &[&str]); 4] = [
    ("response_not_exported", &["R-067"]),
    ("response_other_request", &["R-067"]),
    ("admission_unsigned", &["R-067"]),
    ("response_tail", &["R-006"]),
];
/// One owner request authorization.
const ONE_AUTHORIZATION: i128 = 1;

/// How many admission requests the tool reported since `mark`.
fn admission_requests_reported(world: &World, tool: usize, mark: usize) -> usize {
    world
        .tool_events_since(Participant::Tool(tool), mark)
        .iter()
        .filter(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_ADMISSION_REQUEST.0)
        .count()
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
    Ok(admission_requests_reported(world, tool, mark))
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
        let forged = bytes_of(&forged, "bytes")?;
        world.inject(Participant::Tool(group.tool), &host.address, forged)?;
        settle_network(&mut world, TEST)?;
        for (variant, requirements) in RESPONSE_VARIANTS {
            captured.set(&mut world, &host, "response_variant", Value::Text(variant.to_owned()))?;
            let reported = ask_for_admission_requests(&mut world, TEST, group.tool)?;
            let claim = Claim {
                test: TEST,
                requirements,
                section: "format 11.4, 3.5",
                expected: "the tool takes nothing of a host response keyed without the secret its request exported \
                           or with the keys of another request, or whose content has a byte beyond its last field, \
                           nor an admission request whose host signature does not verify: no \
                           CPB_TOOL_EVENT_ADMISSION_REQUEST",
                strength: Strength::Required,
            };
            let observed = format!("{variant}: {reported} admission requests reported");
            if record(&world, claim, &observed, reported == 0)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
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
