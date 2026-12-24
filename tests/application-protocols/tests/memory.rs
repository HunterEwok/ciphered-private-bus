// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a responder remembers of requests of the mode at most once, for each requester and protocol and
//! across its sessions (application-protocols.md 3.7), and the errors its application answers with (3.9).

use cpb_application_protocols_sys::cpb_protocols_log_cause;
use cpb_application_protocols_tests::messages::{ExchangeId, MAX_DIAGNOSTIC_LENGTH, Message, Request, code};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, IDEMPOTENT, ModeRule, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, THIRD, answer_to, silent_or, told};
use cpb_application_protocols_tests::stand::{LAMP, OK, SENSOR, Stand, everything};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_sys::cpb_diagnostics_mode;

/// The seed of every run in this file.
const SEED: u64 = 0x4D45_4D4F;
/// The errors with which a responder may meet a copy of a request it has executed.
const EXECUTED_BEFORE: [u16; 2] = [code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN];
/// The code reserved for no error, and the first and the last of those that no version of the form assigns.
const CODES_NOT_ASSIGNED: [u16; 3] = [0, code::FIRST_UNASSIGNED, code::LAST_UNASSIGNED];

/// A device of the library that answers two devices of another maker.
fn with_two_askers(test: &str, setup: Setup) -> Result<Stand, Failure> {
    Stand::new(test, SEED, vec![None, Some(setup), None])
}

/// The library, whose two private protocols both tell the mode by the first byte.
fn two_protocols_with_modes() -> Setup {
    let mut setup = everything();
    for definition in &mut setup.definitions {
        definition.mode = ModeRule::FirstByte;
    }
    setup
}

/// Sends a request of the mode at most once from `asker` and serves it: how often it was executed, and
/// what the asker got.
fn asks_from(
    stand: &mut Stand,
    asker: usize,
    protocol: u16,
    request: &Request,
) -> Result<(usize, Vec<Message>), Failure> {
    stand.plain_message(asker, ANSWERER, protocol, &Message::Request(request.clone()))?;
    let mut answers = stand.plain_messages(asker)?;
    let executed = stand.serve(ANSWERER)?.len();
    answers.extend(stand.plain_messages(asker)?);
    Ok((executed, answers))
}

/// The memory is kept for each pair of a requester and a protocol: one identifier used by two requesters,
/// and by one requester in two protocols, names different requests.
///
/// Requirement: S-007
/// Requirement: L-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn requesters_and_protocols_are_remembered_apart() -> Result<(), Failure> {
    let test = test_name!("requesters_and_protocols_are_remembered_apart");
    let mut stand = with_two_askers(test, two_protocols_with_modes())?;
    let request = stand.lamp_request(AT_MOST_ONCE, 5, b"on")?;
    let pairs = [(ASKER, LAMP), (THIRD, LAMP), (ASKER, SENSOR), (THIRD, SENSOR)];
    for expected in [1, 0] {
        for (asker, protocol) in pairs {
            let (executed, answers) = asks_from(&mut stand, asker, protocol, &request)?;
            stand.check(
                &["S-007", "L-014"],
                "3.7",
                &format!("the first copy of each pair is executed, the second is not: {expected}"),
                &format!("member {asker}, protocol {protocol:#06x}: executed {executed} times, {}", told(&answers)),
                executed == expected && answers == [Message::response(request.exchange, &answer_to(&request.body))],
            )?;
        }
    }
    stand.finish()
}

/// Without room for the threshold of a new requester its requests of the mode at most once are discarded
/// without an answer, and the memory of the others stays.
///
/// Requirement: P-027
/// Requirement: P-051
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn no_room_for_a_new_requester_means_silence() -> Result<(), Failure> {
    let test = test_name!("no_room_for_a_new_requester_means_silence");
    let mut setup = everything();
    setup.limits.max_request_sources = 1;
    setup.limits.max_request_records = 1;
    let mut stand = with_two_askers(test, setup)?;
    let mut executed_before = Vec::new();
    for number in 1..=3 {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        let (executed, answers) = asks_from(&mut stand, ASKER, LAMP, &request)?;
        stand.check(&["L-014"], "3.6", "a new request is executed", &told(&answers), executed == 1)?;
        executed_before.push(request);
    }
    for number in 1..=3 {
        let request = stand.plain_request(THIRD, ANSWERER, number, 1, &[AT_MOST_ONCE])?;
        let (executed, answers) = asks_from(&mut stand, THIRD, LAMP, &request)?;
        stand.check(
            &["P-027"],
            "3.7",
            "a request of another requester is discarded without an answer",
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 0 && answers.is_empty(),
        )?;
    }
    for request in &executed_before {
        let (executed, answers) = asks_from(&mut stand, ASKER, LAMP, request)?;
        let same = answers == [Message::response(request.exchange, &answer_to(&request.body))];
        stand.check(
            &["P-051"],
            "3.7, 9.4",
            "the threshold of the first requester was not dropped: no copy is executed",
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 0 && (same || silent_or(&answers, &EXECUTED_BEFORE)),
        )?;
    }
    let request = stand.plain_request(THIRD, ANSWERER, 9, 1, &[IDEMPOTENT])?;
    let (executed, answers) = asks_from(&mut stand, THIRD, LAMP, &request)?;
    stand.check(
        &["S-006"],
        "3.4",
        "an idempotent request needs no memory and is answered",
        &format!("executed {executed} times, {}", told(&answers)),
        executed == 1 && answers.len() == 1,
    )?;
    stand.finish()
}

/// A responder that begins a new session finishes what it executes and sends the response in the new
/// session; a copy of the request is executed neither before nor after that.
///
/// Requirement: S-019
/// Requirement: P-022
/// Requirement: P-024
/// Requirement: S-013
/// Requirement: L-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_responder_finishes_its_requests_in_a_new_session() -> Result<(), Failure> {
    let test = test_name!("a_responder_finishes_its_requests_in_a_new_session");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let finished = stand.lamp_request(AT_MOST_ONCE, 1, b"quick")?;
    let (executed, first) = stand.asks_and_is_served(LAMP, &finished)?;
    stand.check(&["L-014"], "3.6", "a request is executed", &told(&first), executed == 1)?;
    let running = stand.lamp_request(AT_MOST_ONCE, 2, b"slow")?;
    stand.asks(LAMP, &running)?;
    let held = stand.requests(ANSWERER)?;
    stand.new_session(ANSWERER)?;
    let answers = stand.asks(LAMP, &running)?;
    let again = stand.requests(ANSWERER)?.len();
    stand.check(
        &["P-022", "S-013"],
        "3.7",
        "a copy in the new session of a request that is still executed is discarded",
        &format!("given {} times before and {again} times after, {}", held.len(), told(&answers)),
        held.len() == 1 && again == 0 && answers.is_empty(),
    )?;
    for event in &held {
        stand.answer(ANSWERER, event)?;
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    stand.check(
        &["S-019", "L-040"],
        "3.7",
        "the response is sent in the new session",
        &told(&answers),
        answers == [Message::response(running.exchange, &answer_to(&running.body))],
    )?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &finished)?;
    stand.check(
        &["S-013", "P-024", "L-040"],
        "3.5, 3.6, 3.7",
        "a copy of a request finished in the earlier session is not executed: it gets the kept response or an error",
        &format!("executed {executed} times, {}", told(&answers)),
        executed == 0 && (answers == first || silent_or(&answers, &EXECUTED_BEFORE)),
    )?;
    let request = stand.lamp_request(AT_MOST_ONCE, 3, b"next")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(&["L-014"], "3.6", "a new request in the new session is executed", &told(&answers), executed == 1)?;
    stand.finish()
}

/// A request executed before the new session of the requester, or before a new group state, is not executed
/// again after it: the memory outlives the transfer, the pipe and the group state.
///
/// Requirement: P-023
/// Requirement: L-038
/// Requirement: L-039
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_memory_outlives_the_transfer() -> Result<(), Failure> {
    let test = test_name!("the_memory_outlives_the_transfer");
    let mut setup = everything();
    setup.limits.max_request_records = 2;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let mut requests = Vec::new();
    for number in 1..=4 {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        let (_, first) = stand.asks_and_is_served(LAMP, &request)?;
        requests.push((request, first));
    }
    for step in ["a new group state", "a new session of the requester"] {
        if step == "a new group state" {
            stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(b"another name")])?;
        } else {
            stand.new_session(ASKER)?;
        }
        for (request, first) in &requests {
            let (executed, answers) = stand.asks_and_is_served(LAMP, request)?;
            stand.check(
                &["P-023", "L-038", "L-039"],
                "3.7, B",
                &format!("after {step} no copy of an executed request is executed"),
                &format!("{}: executed {executed} times, {}", request.exchange, told(&answers)),
                executed == 0 && (answers == *first || silent_or(&answers, &EXECUTED_BEFORE)),
            )?;
        }
    }
    stand.finish()
}

/// A responder that restarts executes no request of its earlier session.
///
/// Requirement: L-037
/// Requirement: S-009
/// Requirement: S-013
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_restarted_responder_executes_no_earlier_request() -> Result<(), Failure> {
    let test = test_name!("a_restarted_responder_executes_no_earlier_request");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let finished = stand.lamp_request(AT_MOST_ONCE, 1, b"quick")?;
    stand.asks_and_is_served(LAMP, &finished)?;
    let running = stand.lamp_request(AT_MOST_ONCE, 2, b"slow")?;
    stand.asks(LAMP, &running)?;
    stand.requests(ANSWERER)?;
    let never_arrived = stand.lamp_request(AT_MOST_ONCE, 3, b"lost")?;
    stand.restart(ANSWERER)?;
    for request in [&finished, &running, &never_arrived] {
        let (executed, answers) = stand.asks_and_is_served(LAMP, request)?;
        stand.check(
            &["L-037", "S-009", "S-013"],
            "3.4, 3.6, B",
            "a request of the earlier session gets outcome_unknown and is not executed",
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 0 && answers == [Message::error(request.exchange, code::OUTCOME_UNKNOWN)],
        )?;
    }
    let state = stand.lamp_request(IDEMPOTENT, 4, b"state")?;
    let state = Request { responder_boot_count: finished.responder_boot_count, ..state };
    let (executed, answers) = stand.asks_and_is_served(LAMP, &state)?;
    stand.check(
        &["S-014"],
        "3.6",
        "an idempotent request of the earlier session is executed",
        &told(&answers),
        executed == 1,
    )?;
    stand.finish()
}

/// The library knows nothing of the requests before it was made: in a session that was running already it
/// executes none of the mode at most once, and in the next one it does.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn protocols_made_in_a_running_session_execute_once_the_next_begins() -> Result<(), Failure> {
    let test = test_name!("protocols_made_in_a_running_session_execute_once_the_next_begins");
    let mut stand = Stand::running(test, SEED, vec![None, Some(everything())])?;
    stand.new_session(ASKER)?;
    let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    let logs = stand.logs(ANSWERER)?;
    stand.check(
        &["S-008"],
        "3.4, 3.7",
        "in a session that began before the protocols were made, no request of the mode at most once is executed",
        &format!("executed {executed} times, {}, logs {logs:?}", told(&answers)),
        executed == 0
            && answers.is_empty()
            && logs.iter().any(|log| log.cause == cpb_protocols_log_cause::CPB_PROTOCOLS_LOG_SESSION_BEGAN_BEFORE),
    )?;
    stand.new_session(ANSWERER)?;
    let request = stand.lamp_request(AT_MOST_ONCE, 2, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(&["L-014"], "3.6", "in the next session it is executed", &told(&answers), executed == 1)?;
    stand.finish()
}

/// Every code the application gives reaches the requester, in one data packet, with the identifier of the
/// request; a copy brings the same error and is not executed.
///
/// Requirement: S-001
/// Requirement: S-017
/// Requirement: L-008
/// Requirement: L-016
/// Requirement: L-017
/// Requirement: L-021
/// Requirement: L-025
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_errors_of_the_application_reach_the_requester() -> Result<(), Failure> {
    let test = test_name!("the_errors_of_the_application_reach_the_requester");
    let codes = [
        code::MALFORMED_REQUEST,
        code::NOT_SUPPORTED,
        code::NOT_ALLOWED,
        code::BUSY,
        code::EXECUTION_FAILED,
        code::PROTOCOL_SPECIFIC_FIRST,
        u16::MAX,
    ];
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    for (number, error_code) in (1..).zip(codes) {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        stand.asks(LAMP, &request)?;
        for event in stand.requests(ANSWERER)? {
            let status = stand.refuse(ANSWERER, &event, error_code, Some("the cause"))?;
            stand.sent("cpb_protocols_send_error", status)?;
        }
        stand.settle()?;
        let answers = stand.plain_messages(ASKER)?;
        let expected = [Message::error(request.exchange, error_code)];
        stand.check(
            &["S-001", "S-017", "L-016", "L-017", "L-021", "L-025"],
            "3.1, 3.9",
            &format!("the error {error_code:#06x} reaches the requester without a diagnostic in release mode"),
            &told(&answers),
            answers == expected,
        )?;
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-008"],
            "3.6",
            "a copy brings the same error and is not executed",
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 0 && answers == expected,
        )?;
    }
    stand.finish()
}

/// Whether `text` is `whole`, or the start of it that ends at the last character within the longest
/// diagnostic.
fn is_cut(whole: &str, text: &str) -> bool {
    let end = whole.char_indices().map(|(start, character)| start.saturating_add(character.len_utf8()));
    whole.get(..end.take_while(|end| *end <= MAX_DIAGNOSTIC_LENGTH).last().unwrap_or(0)) == Some(text)
}

/// The diagnostic of an error is empty in release mode; in debug mode it is at most 255 bytes of UTF-8,
/// also where the cut falls inside a character. The log tells of the error in both modes.
///
/// Requirement: P-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_diagnostic_follows_the_mode() -> Result<(), Failure> {
    let test = test_name!("the_diagnostic_follows_the_mode");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let two_bytes_each = "\u{e9}".repeat(MAX_DIAGNOSTIC_LENGTH);
    let causes = [None, Some("the lamp is broken"), Some(two_bytes_each.as_str())];
    let modes = [cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE, cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG];
    let mut number = 0;
    for mode in modes {
        let status = stand.set_diagnostics(ANSWERER, mode)?;
        stand.sent("cpb_protocols_set_diagnostics_mode", status)?;
        let release = mode == cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE;
        for cause in causes {
            number += 1;
            stand.logs(ANSWERER)?;
            let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
            stand.asks(LAMP, &request)?;
            for event in stand.requests(ANSWERER)? {
                let status = stand.refuse(ANSWERER, &event, code::EXECUTION_FAILED, cause)?;
                stand.sent("cpb_protocols_send_error", status)?;
            }
            stand.settle()?;
            let answers = stand.plain_messages(ASKER)?;
            let [Message::Error { code: code::EXECUTION_FAILED, diagnostic, exchange }] = answers.as_slice() else {
                return stand.check(&["P-031"], "3.9", "the error arrives", &told(&answers), false);
            };
            let sent = std::str::from_utf8(diagnostic).ok();
            let given = cause.unwrap_or_default();
            stand.check(
                &["P-031"],
                "3.9",
                &format!(
                    "the diagnostic is empty in release mode and the cause, cut to 255 bytes, in debug mode: {mode:?}"
                ),
                &format!("{} bytes: {sent:?}", diagnostic.len()),
                *exchange == request.exchange
                    && sent.is_some_and(|text| if release { text.is_empty() } else { is_cut(given, text) }),
            )?;
            let logs = stand.logs(ANSWERER)?;
            stand.check_recommended(
                &["P-031"],
                "3.9",
                "the log tells of the error in both modes",
                &format!("{logs:?}"),
                logs.iter()
                    .any(|log| log.error_code == code::EXECUTION_FAILED && log.exchange == Some(request.exchange)),
            )?;
        }
    }
    stand.finish()
}

/// The code 0 is reserved for no error, and the codes from 0x000A to 0x7FFF are for a new version of the form
/// to assign: the library sends none of them, and the request keeps waiting.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_error_with_a_code_nobody_assigned_is_not_sent() -> Result<(), Failure> {
    let test = test_name!("an_error_with_a_code_nobody_assigned_is_not_sent");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let request = stand.lamp_request(IDEMPOTENT, 1, b"on")?;
    stand.asks(LAMP, &request)?;
    for event in stand.requests(ANSWERER)? {
        for unassigned in CODES_NOT_ASSIGNED {
            let status = stand.refuse(ANSWERER, &event, unassigned, None)?;
            stand.check(
                &[],
                "8, 10.2",
                &format!("the code {unassigned:#06x}, which no version of the form assigns, is refused"),
                &format!("{status:?}"),
                status != OK,
            )?;
        }
        stand.answer(ANSWERER, &event)?;
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let expected = [Message::response(request.exchange, &answer_to(&request.body))];
    stand.check(&[], "3.9", "the request is then answered with a response", &told(&answers), answers == expected)?;
    let unknown = ExchangeId::new(0, 0);
    let status = stand.repeat_notification(ANSWERER, unknown)?;
    stand.check(&[], "3.8", "no answer is a notification", &format!("{status:?}"), status != OK)?;
    stand.finish()
}
