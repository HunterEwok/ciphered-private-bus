// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The table of the responder, line by line (application-protocols.md 3.6). A device of another maker
//! asks, and the library answers.

use cpb_application_protocols_sys::{cpb_protocols_log_cause, cpb_protocols_status, cpb_request_mode};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, EXCHANGE_HEADER_LENGTH, ExchangeId, MAX_PAYLOAD_LENGTH, Message, REQUEST_HEADER_LENGTH,
    Request, TRANSFER_RECEIPT, code, packets,
};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Definition, Detail, IDEMPOTENT, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, MODES, answer_to, code_of, lamp_body, silent_or, told};
use cpb_application_protocols_tests::stand::{
    FILES, LAMP, LONGEST_REQUEST, LONGEST_RESPONSE, OK, Stand, everything, lamp, limits,
};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x5245_5350;
/// A byte that names no mode in the test protocol.
const NO_MODE: u8 = 0x03;
/// More packets than the longest request the library takes in the test protocol.
const TOO_LONG_REQUEST: u32 = LONGEST_REQUEST + 1;
/// The bytes of a body that fill packet 1 of a request, and of a response.
const FIRST_PACKET_OF_REQUEST: usize = MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH;
const FIRST_PACKET_OF_RESPONSE: usize = MAX_PAYLOAD_LENGTH - EXCHANGE_HEADER_LENGTH;

/// The library as a responder that takes requests of `longest_request` data packets.
fn taking(longest_request: u32) -> Setup {
    let mut setup = everything();
    for definition in &mut setup.definitions {
        if definition.number == LAMP {
            *definition = Definition { longest_request, ..lamp() };
        }
    }
    setup
}

/// What came of a request, for a result line.
fn came(executed: usize, answers: &[Message]) -> String {
    format!("executed {executed} times, answered: {}", told(answers))
}

/// Line 10: the request reaches the application with its mode, its body and the length of the response the
/// requester takes, and the response goes back with the identifier of the request.
///
/// Requirement: L-014
/// Requirement: S-001
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_is_executed_and_answered() -> Result<(), Failure> {
    let mut stand = Stand::plain_asker(test_name!("a_request_is_executed_and_answered"), SEED, everything())?;
    for (number, mode) in (1..).zip(MODES) {
        let request = stand.plain_request(ASKER, ANSWERER, number, LONGEST_RESPONSE, &lamp_body(mode, b"on"))?;
        let early = stand.asks(LAMP, &request)?;
        let given = stand.requests(ANSWERER)?;
        let told_mode = if mode == IDEMPOTENT {
            cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT
        } else {
            cpb_request_mode::CPB_REQUEST_MODE_AT_MOST_ONCE
        };
        let [event] = given.as_slice() else {
            return stand.check(&["L-014"], "3.6", "the request is given once", &format!("{given:?}"), false);
        };
        let Detail::Request { request: name, mode: seen, max_response_length, body } = event.detail.clone() else {
            return Err(Failure::from("not a request"));
        };
        let held = early.is_empty()
            && event.exchange == request.exchange
            && event.protocol == LAMP
            && event.device == stand.reference(ASKER)?
            && seen == told_mode
            && max_response_length == LONGEST_RESPONSE
            && body == request.body;
        stand.check(
            &["L-014"],
            "3.6",
            "the application is given the request as it was sent",
            &format!("{event:?}"),
            held,
        )?;
        let (status, lent) = stand.request_body(ANSWERER, name)?;
        stand.check(
            &[],
            "3.6",
            "the body is lent until the request is answered",
            &format!("{status:?}"),
            status == OK && lent == request.body,
        )?;
        stand.answer(ANSWERER, event)?;
        stand.settle()?;
        let answers = stand.plain_messages(ASKER)?;
        let expected = [Message::response(request.exchange, &answer_to(&request.body))];
        stand.check(
            &["L-014", "S-001"],
            "3.1, 3.6",
            "the response has the identifier of the request and the body the application gave",
            &told(&answers),
            answers == expected,
        )?;
        let (again, _) = stand.respond(ANSWERER, name, b"")?;
        let (lent, _) = stand.request_body(ANSWERER, name)?;
        let not_held = cpb_protocols_status::CPB_PROTOCOLS_STATUS_NOT_HELD;
        stand.check(
            &[],
            "3.6",
            "a request is answered once and is then no longer held",
            &format!("a second response: {again:?}, its body: {lent:?}"),
            again == not_held && lent == not_held,
        )?;
    }
    stand.finish()
}

/// Line 1: a request shorter than its header or that takes no response is discarded without an answer.
///
/// Requirement: L-005
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_unreadable_request_is_discarded_unanswered() -> Result<(), Failure> {
    let test = test_name!("an_unreadable_request_is_discarded_unanswered");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let whole = Message::Request(stand.plain_request(ASKER, ANSWERER, 1, 1, b"")?).write();
    let mut messages: Vec<Vec<u8>> = (EXCHANGE_HEADER_LENGTH..REQUEST_HEADER_LENGTH)
        .map(|length| whole.iter().take(length).copied().collect())
        .collect();
    for mode in MODES {
        messages.push(Message::Request(stand.plain_request(ASKER, ANSWERER, 1, 0, &lamp_body(mode, b""))?).write());
    }
    stand.logs(ANSWERER)?;
    for bytes in messages {
        stand.plain_bytes(ASKER, ANSWERER, LAMP, &bytes)?;
        let (executed, answers) = (stand.requests(ANSWERER)?.len(), stand.plain_messages(ASKER)?);
        stand.check(
            &["L-005"],
            "3.6",
            &format!("a request of {} bytes that breaks line 1 is discarded without an answer", bytes.len()),
            &came(executed, &answers),
            executed == 0 && answers.is_empty(),
        )?;
        let logs = stand.logs(ANSWERER)?;
        let cause = cpb_protocols_log_cause::CPB_PROTOCOLS_LOG_UNREADABLE_REQUEST;
        stand.check_recommended(
            &["L-005"],
            "3.6",
            "the discarded request is logged",
            &format!("{logs:?}"),
            logs.iter().any(|log| log.cause == cause),
        )?;
    }
    stand.finish()
}

/// Line 2: a responder without a permission to the requester executes nothing.
///
/// Requirement: L-006
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_without_a_way_back_is_not_executed() -> Result<(), Failure> {
    let test = test_name!("a_request_without_a_way_back_is_not_executed");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    stand.permit(ANSWERER, ASKER, false)?;
    for (number, mode) in (1..).zip(MODES) {
        let request = stand.lamp_request(mode, number, b"on")?;
        stand.asks(LAMP, &request)?;
        let executed = stand.requests(ANSWERER)?.len();
        stand.check(
            &["L-006"],
            "3.6",
            "a request the responder has no permission to answer is not executed",
            &format!("executed {executed} times"),
            executed == 0,
        )?;
    }
    stand.permit(ANSWERER, ASKER, true)?;
    let request = stand.lamp_request(AT_MOST_ONCE, 3, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(
        &["L-014"],
        "3.6",
        "with the permission back a new request is executed",
        &came(executed, &answers),
        executed == 1 && answers.len() == 1,
    )?;
    stand.finish()
}

/// Line 3: a copy of a request that is being executed brings nothing until the execution ends.
///
/// Requirement: L-007
/// Requirement: P-018
/// Requirement: S-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_copy_of_a_running_request_is_discarded() -> Result<(), Failure> {
    let test = test_name!("a_copy_of_a_running_request_is_discarded");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
    stand.asks(LAMP, &request)?;
    let first = stand.requests(ANSWERER)?;
    let answers = stand.asks(LAMP, &request)?;
    let again = stand.requests(ANSWERER)?.len();
    stand.check(
        &["L-007", "P-018", "S-007"],
        "3.6",
        "a copy that arrives while the first is executed is discarded",
        &format!("first given {} times, the copy {}", first.len(), came(again, &answers)),
        first.len() == 1 && again == 0 && answers.is_empty(),
    )?;
    for event in &first {
        stand.answer(ANSWERER, event)?;
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let expected = [Message::response(request.exchange, &answer_to(&request.body))];
    stand.check(
        &["L-007"],
        "3.6",
        "one response follows when the execution ends",
        &told(&answers),
        answers == expected,
    )?;
    stand.finish()
}

/// Line 4: a copy of an executed request brings the same response or error again, whether the application
/// answered with one or the other.
///
/// Requirement: L-008
/// Requirement: S-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_copy_of_an_answered_request_brings_its_answer_again() -> Result<(), Failure> {
    let test = test_name!("a_copy_of_an_answered_request_brings_its_answer_again");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    for (number, with_error) in (1..).zip([false, true]) {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        stand.asks(LAMP, &request)?;
        for event in stand.requests(ANSWERER)? {
            if with_error {
                let status = stand.refuse(ANSWERER, &event, code::EXECUTION_FAILED, None)?;
                stand.sent("cpb_protocols_send_error", status)?;
            } else {
                stand.answer(ANSWERER, &event)?;
            }
        }
        stand.settle()?;
        let first = stand.plain_messages(ASKER)?;
        let expected = if with_error {
            Message::error(request.exchange, code::EXECUTION_FAILED)
        } else {
            Message::response(request.exchange, &answer_to(&request.body))
        };
        stand.check(&["L-014"], "3.6", "the request is answered", &told(&first), first == [expected])?;
        for _ in 0..2 {
            let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
            stand.check(
                &["L-008", "S-007"],
                "3.6",
                "a copy of a request whose answer is kept brings the same answer, and is not executed",
                &came(executed, &answers),
                executed == 0 && answers == first,
            )?;
        }
    }
    stand.finish()
}

/// An idempotent request is executed for each copy, whatever `responder_boot_count` says.
///
/// Requirement: S-006
/// Requirement: S-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_idempotent_request_is_answered_for_every_copy() -> Result<(), Failure> {
    let test = test_name!("an_idempotent_request_is_answered_for_every_copy");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let request = stand.lamp_request(IDEMPOTENT, 1, b"state")?;
    let old = Request { responder_boot_count: request.responder_boot_count.saturating_sub(1), ..request.clone() };
    let ahead = Request { responder_boot_count: u32::MAX, ..request.clone() };
    for copy in [&request, &request, &old, &ahead] {
        let (executed, answers) = stand.asks_and_is_served(LAMP, copy)?;
        let expected = [Message::response(copy.exchange, &answer_to(&copy.body))];
        stand.check(
            &["S-006", "S-014"],
            "3.4, 3.6",
            &format!("a copy with responder_boot_count {} is executed and answered", copy.responder_boot_count),
            &came(executed, &answers),
            executed == 1 && answers == expected,
        )?;
    }
    stand.finish()
}

/// Line 5: a responder that no longer keeps a response says so and does not execute the request.
///
/// Requirement: L-009
/// Requirement: P-021
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_that_is_not_kept_is_not_made_anew() -> Result<(), Failure> {
    let test = test_name!("a_response_that_is_not_kept_is_not_made_anew");
    let mut setup = everything();
    setup.limits.max_outgoing_messages = 2;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let mut requests = Vec::new();
    for number in 1..=4 {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-014"],
            "3.6",
            "a new request is executed",
            &came(executed, &answers),
            executed == 1 && answers.len() == 1,
        )?;
        requests.push((request, answers));
    }
    let (request, _) = requests.first().ok_or("no request")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, request)?;
    let told_codes = [code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN];
    stand.check(
        &["L-009", "P-021"],
        "3.6, 3.7",
        "a copy of a request whose response gave way to later ones gets response_not_kept, or outcome_unknown once \
         its record is forgotten too, and is not executed",
        &came(executed, &answers),
        executed == 0 && silent_or(&answers, &told_codes),
    )?;
    stand.check_recommended(
        &["L-009"],
        "3.6",
        "with room for its record, the error is response_not_kept",
        &told(&answers),
        code_of(&answers) == Some(code::RESPONSE_NOT_KEPT),
    )?;
    stand.finish()
}

/// Line 6: a request of the mode at most once that belongs to another session of the responder is not
/// executed.
///
/// Requirement: L-010
/// Requirement: S-009
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_of_another_session_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_request_of_another_session_is_refused");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let current = stand.state(ANSWERER)?.boot_count;
    let others = [0, current.saturating_sub(1), current.saturating_add(1), u32::MAX];
    for (number, responder_boot_count) in (1..).zip(others) {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        let request = Request { responder_boot_count, ..request };
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-010", "S-009"],
            "3.6",
            &format!("a request for the session {responder_boot_count} in the session {current} gets outcome_unknown"),
            &came(executed, &answers),
            executed == 0 && answers == [Message::error(request.exchange, code::OUTCOME_UNKNOWN)],
        )?;
    }
    stand.finish()
}

/// The threshold: with few records, no copy of an old request is executed, and new ones are.
///
/// Requirement: L-010
/// Requirement: P-021
/// Requirement: P-023
/// Requirement: S-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn forgotten_requests_are_never_executed_again() -> Result<(), Failure> {
    /// Requests, many more than the responder has records for.
    const REQUESTS: u32 = 12;
    let test = test_name!("forgotten_requests_are_never_executed_again");
    let mut setup = everything();
    setup.limits.max_request_records = 2;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let mut requests = Vec::new();
    for number in 1..=REQUESTS {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-014"],
            "3.6, 3.7",
            "a request above every other is executed though the records are used up",
            &came(executed, &answers),
            executed == 1 && answers.len() == 1,
        )?;
        requests.push((request, answers));
    }
    for (request, first) in &requests {
        let (executed, answers) = stand.asks_and_is_served(LAMP, request)?;
        stand.check(
            &["L-010", "P-021", "P-023", "S-007"],
            "3.6, 3.7",
            &format!(
                "a copy of the request {} is not executed; it gets its answer or an error of line 5 or 6",
                request.exchange
            ),
            &came(executed, &answers),
            executed == 0
                && (answers == *first || silent_or(&answers, &[code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN])),
        )?;
    }
    let request = stand.lamp_request(AT_MOST_ONCE, REQUESTS + 1, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(&["L-014"], "3.6", "the next new request is executed", &came(executed, &answers), executed == 1)?;
    stand.finish()
}

/// The record of a request that is being executed outlasts any number of later ones.
///
/// Requirement: P-022
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_running_request_is_never_forgotten() -> Result<(), Failure> {
    let test = test_name!("a_running_request_is_never_forgotten");
    let mut setup = everything();
    setup.limits.max_request_records = 2;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let running = stand.lamp_request(AT_MOST_ONCE, 1, b"slow")?;
    stand.asks(LAMP, &running)?;
    let held = stand.requests(ANSWERER)?;
    for number in 2..=6 {
        let request = stand.lamp_request(AT_MOST_ONCE, number, b"quick")?;
        stand.asks_and_is_served(LAMP, &request)?;
        let answers = stand.asks(LAMP, &running)?;
        let executed = stand.requests(ANSWERER)?.len();
        stand.check(
            &["P-022"],
            "3.7",
            "a copy of the request that is being executed is discarded",
            &came(executed, &answers),
            executed == 0 && answers.is_empty(),
        )?;
    }
    for event in &held {
        stand.answer(ANSWERER, event)?;
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let expected = [Message::response(running.exchange, &answer_to(&running.body))];
    stand.check(&["P-022"], "3.7", "it is answered when its execution ends", &told(&answers), answers == expected)?;
    stand.finish()
}

/// Line 7: a request longer than the responder takes is refused by the length its setup packet states, and
/// a copy that states less is not executed after that.
///
/// Requirement: L-011
/// Requirement: P-025
/// Requirement: P-026
/// Requirement: S-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_that_is_too_long_is_refused_for_good() -> Result<(), Failure> {
    let test = test_name!("a_request_that_is_too_long_is_refused_for_good");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    for (number, mode) in (1..).zip(MODES) {
        let request = stand.lamp_request(mode, number, b"on")?;
        let bytes = Message::Request(request.clone()).write();
        stand.plain_payloads((ASKER, ANSWERER), LAMP, TOO_LONG_REQUEST, &packets(&bytes))?;
        stand.settle()?;
        let executed = stand.requests(ANSWERER)?.len();
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &["L-011", "S-038"],
            "3.6, 7.3",
            "a transfer of three data packets, where the responder takes two, gets request_too_long",
            &came(executed, &answers),
            executed == 0 && answers == [Message::error(request.exchange, code::REQUEST_TOO_LONG)],
        )?;
        if mode == IDEMPOTENT {
            continue;
        }
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        let codes = [code::REQUEST_TOO_LONG, code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN];
        stand.check(
            &["P-025", "P-026"],
            "3.7",
            "a later copy of the refused request is not executed, though its transfer is short enough",
            &came(executed, &answers),
            executed == 0 && silent_or(&answers, &codes),
        )?;
    }
    stand.finish()
}

/// The longest request the responder takes is executed, and every body is given whole.
///
/// Requirement: L-014
/// Requirement: P-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn requests_of_every_length_are_given_whole() -> Result<(), Failure> {
    let test = test_name!("requests_of_every_length_are_given_whole");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let two_packets = FIRST_PACKET_OF_REQUEST + MAX_PAYLOAD_LENGTH;
    let lengths = [1, FIRST_PACKET_OF_REQUEST - 1, FIRST_PACKET_OF_REQUEST, FIRST_PACKET_OF_REQUEST + 1, two_packets];
    for (number, length) in (1..).zip(lengths) {
        let rest: Vec<u8> = (0..=u8::MAX).cycle().take(length.saturating_sub(1)).collect();
        let request = stand.lamp_request(AT_MOST_ONCE, number, &rest)?;
        stand.asks(LAMP, &request)?;
        let given = stand.requests(ANSWERER)?;
        let bodies: Vec<&Vec<u8>> = given
            .iter()
            .filter_map(|event| if let Detail::Request { body, .. } = &event.detail { Some(body) } else { None })
            .collect();
        stand.check(
            &["L-014"],
            "3.2, 3.6",
            &format!("a body of {length} bytes is given whole"),
            &format!("bodies of {:?} bytes", bodies.iter().map(|body| body.len()).collect::<Vec<_>>()),
            bodies == [&request.body],
        )?;
        for event in &given {
            stand.answer(ANSWERER, event)?;
        }
        stand.settle()?;
        stand.plain_messages(ASKER)?;
    }
    let rest = vec![0; FIRST_PACKET_OF_REQUEST - 1];
    let request = Message::Request(stand.lamp_request(AT_MOST_ONCE, 9, &rest)?).write();
    let mut payloads = packets(&request);
    payloads.push(Vec::new());
    stand.plain_payloads((ASKER, ANSWERER), LAMP, LONGEST_REQUEST, &payloads)?;
    stand.settle()?;
    let executed = stand.serve(ANSWERER)?.len();
    let answers = stand.plain_messages(ASKER)?;
    stand.check(
        &["P-004"],
        "3.2",
        "a message whose last packet carries nothing after a full one is taken",
        &came(executed, &answers),
        executed == 1 && answers.len() == 1,
    )?;
    let request = Message::Request(stand.lamp_request(AT_MOST_ONCE, 10, b"on")?).write();
    stand.plain_payloads((ASKER, ANSWERER), LAMP, LONGEST_REQUEST, &packets(&request))?;
    stand.settle()?;
    let executed = stand.serve(ANSWERER)?.len();
    stand.check(
        &["S-003"],
        "3.2",
        "a message shorter than max_transfer_length, an upper bound, is taken",
        &format!("executed {executed} times"),
        executed == 1,
    )?;
    stand.finish()
}

/// Line 8: while the application executes as much as there is room for, a further request is refused or
/// discarded, and a refused one of the mode at most once is not executed later.
///
/// Requirement: L-012
/// Requirement: P-020
/// Requirement: P-025
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_responder_without_room_executes_nothing_more() -> Result<(), Failure> {
    /// Requests sent at once, more than the responder has places for in every setup below.
    const REQUESTS: u32 = 8;
    let test = test_name!("a_responder_without_room_executes_nothing_more");
    let few_incoming = (3, 8);
    let few_outgoing = (8, 3);
    for (max_incoming_messages, max_outgoing_messages) in [few_incoming, few_outgoing] {
        let mut setup = everything();
        setup.limits.max_incoming_messages = max_incoming_messages;
        setup.limits.max_messages_per_sender = max_incoming_messages;
        setup.limits.max_outgoing_messages = max_outgoing_messages;
        let room = max_incoming_messages.min(max_outgoing_messages);
        let mut stand = Stand::plain_asker(test, SEED, setup)?;
        let mut refused = Vec::new();
        let mut held = Vec::new();
        for number in 1..=REQUESTS {
            let request = stand.lamp_request(AT_MOST_ONCE, number, b"on")?;
            let answers = stand.asks(LAMP, &request)?;
            let given = stand.requests(ANSWERER)?;
            stand.check(
                &["L-012", "P-020"],
                "3.6",
                "a request is given to the application, or gets the error busy, or nothing",
                &came(given.len(), &answers),
                if given.is_empty() {
                    silent_or(&answers, &[code::BUSY])
                } else {
                    given.len() == 1 && answers.is_empty()
                },
            )?;
            if given.is_empty() && !answers.is_empty() {
                refused.push(request);
            }
            held.extend(given);
        }
        let most = usize::try_from(room).unwrap_or(usize::MAX);
        stand.check(
            &["L-012"],
            "3.6",
            "the application executes at least one request and never more than there are places",
            &format!("{} at once with {room} places", held.len()),
            !held.is_empty() && held.len() <= most,
        )?;
        for event in &held {
            stand.answer(ANSWERER, event)?;
        }
        stand.settle()?;
        stand.plain_messages(ASKER)?;
        for request in &refused {
            let (executed, answers) = stand.asks_and_is_served(LAMP, request)?;
            stand.check(
                &["P-025"],
                "3.7",
                "a copy of a request that was refused as busy is not executed when there is room again",
                &came(executed, &answers),
                executed == 0,
            )?;
        }
        let request = stand.lamp_request(AT_MOST_ONCE, REQUESTS + 1, b"on")?;
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(&["L-014"], "3.6", "a new request is executed", &came(executed, &answers), executed == 1)?;
        stand.finish()?;
    }
    Ok(())
}

/// Line 9: a packet that is not full, a body that does not tell the mode, and bodies that break the
/// protocols of the document get `malformed_request`.
///
/// Requirement: L-013
/// Requirement: P-026
/// Requirement: S-022
/// Requirement: P-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_malformed_request_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_malformed_request_is_refused");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let whole = Message::Request(stand.lamp_request(AT_MOST_ONCE, 1, &[7; MAX_PAYLOAD_LENGTH])?).write();
    let (first, second) = whole.split_at(MAX_PAYLOAD_LENGTH - 1);
    stand.plain_payloads((ASKER, ANSWERER), LAMP, LONGEST_REQUEST, &[first.to_vec(), second.to_vec()])?;
    stand.settle()?;
    let exchange = ExchangeId::new(stand.state(ASKER)?.boot_count, 1);
    let executed = stand.requests(ANSWERER)?.len();
    let answers = stand.plain_messages(ASKER)?;
    stand.check(
        &["L-013"],
        "3.6",
        "a request whose first of two packets is one byte short gets malformed_request",
        &came(executed, &answers),
        executed == 0 && answers == [Message::error(exchange, code::MALFORMED_REQUEST)],
    )?;
    stand.plain_bytes(ASKER, ANSWERER, LAMP, &whole)?;
    let executed = stand.requests(ANSWERER)?.len();
    let answers = stand.plain_messages(ASKER)?;
    let codes = [code::MALFORMED_REQUEST, code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN];
    stand.check(
        &["P-026"],
        "3.7",
        "a well-formed copy of the refused request is not executed",
        &came(executed, &answers),
        executed == 0 && silent_or(&answers, &codes),
    )?;
    let bodies: [(u16, &[u8], &str); 8] = [
        (LAMP, &[], "S-022"),
        (LAMP, &[NO_MODE, 1], "S-022"),
        (DEVICE_DESCRIPTION, &[], "L-013"),
        (DEVICE_DESCRIPTION, &[1, 0], "L-013"),
        (DEVICE_DESCRIPTION, &[2, 0], "L-013"),
        (DEVICE_DESCRIPTION, &[u8::MAX, 0, 1], "L-013"),
        (TRANSFER_RECEIPT, &[], "L-013"),
        (TRANSFER_RECEIPT, &[0; 11], "L-013"),
    ];
    for (number, (protocol, body, row)) in (2..).zip(bodies) {
        let request = stand.plain_request(ASKER, ANSWERER, number, 1, body)?;
        let answers = stand.asks(protocol, &request)?;
        let executed = stand.requests(ANSWERER)?.len();
        stand.check(
            &[row],
            "3.6, 3.10, 5.1, 6.1",
            &format!("the body {body:02x?} in the protocol {protocol:#06x} gets malformed_request"),
            &came(executed, &answers),
            executed == 0 && answers == [Message::error(request.exchange, code::MALFORMED_REQUEST)],
        )?;
    }
    let longest = stand.protocols(ANSWERER)?.longest_part_of_mode();
    stand.check(
        &["P-033"],
        "3.10",
        "the mode is told from the part of the body in packet 1",
        &format!("{longest} bytes were given"),
        longest <= FIRST_PACKET_OF_REQUEST,
    )?;
    stand.finish()
}

/// The first line whose condition holds decides.
///
/// Requirement: L-008
/// Requirement: L-010
/// Requirement: L-011
/// Requirement: S-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_first_line_that_holds_decides() -> Result<(), Failure> {
    let test = test_name!("the_first_line_that_holds_decides");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
    let (_, first) = stand.asks_and_is_served(LAMP, &request)?;
    let other_session = Request { responder_boot_count: 0, ..request };
    let (executed, answers) = stand.asks_and_is_served(LAMP, &other_session)?;
    stand.check(
        &["L-008"],
        "3.6",
        "line 4 goes before line 6: an identifier that is remembered brings its response",
        &came(executed, &answers),
        executed == 0 && answers == first,
    )?;
    let cases = [
        (AT_MOST_ONCE, true, code::OUTCOME_UNKNOWN, "L-010", "line 6 goes before line 7"),
        (IDEMPOTENT, true, code::REQUEST_TOO_LONG, "S-014", "line 6 is not for an idempotent request, line 7 is"),
        (AT_MOST_ONCE, false, code::REQUEST_TOO_LONG, "L-011", "line 7 goes before line 9"),
    ];
    for (number, (mode, other_session, expected, row, why)) in (2..).zip(cases) {
        let mut request = stand.lamp_request(mode, number, b"on")?;
        if other_session {
            request.responder_boot_count = 0;
        }
        let bytes = Message::Request(request.clone()).write();
        let short_first = vec![bytes, vec![0]];
        stand.plain_payloads((ASKER, ANSWERER), LAMP, TOO_LONG_REQUEST, &short_first)?;
        stand.settle()?;
        let executed = stand.requests(ANSWERER)?.len();
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &[row],
            "3.6",
            why,
            &came(executed, &answers),
            executed == 0 && answers == [Message::error(request.exchange, expected)],
        )?;
    }
    stand.finish()
}

/// Nothing is executed before the last missing packet, in whatever order the packets come; what a new
/// session cuts off is never executed.
///
/// Requirement: S-015
/// Requirement: P-005
/// Requirement: L-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_is_executed_only_when_it_is_whole() -> Result<(), Failure> {
    let test = test_name!("a_request_is_executed_only_when_it_is_whole");
    let mut stand = Stand::plain_asker(test, SEED, taking(3))?;
    let rest: Vec<u8> = (0..=u8::MAX).cycle().take(2 * MAX_PAYLOAD_LENGTH).collect();
    let orders: [[u32; 3]; 6] = [[1, 2, 3], [1, 3, 2], [2, 1, 3], [2, 3, 1], [3, 1, 2], [3, 2, 1]];
    for (number, order) in (1..).zip(orders) {
        let request = stand.lamp_request(AT_MOST_ONCE, number, &rest)?;
        let payloads = packets(&Message::Request(request.clone()).write());
        let count = u32::try_from(payloads.len()).unwrap_or(u32::MAX);
        stand.plain_payloads((ASKER, ANSWERER), LAMP, count, &payloads)?;
        let mut setup_packet = stand.take_from(ASKER)?;
        let data = setup_packet.split_off(1);
        stand.deliver_in_order(ANSWERER, &setup_packet)?;
        for (sent, packet) in (1..).zip(order) {
            let index = usize::try_from(packet.saturating_sub(1)).unwrap_or(usize::MAX);
            let envelope = data.get(index).ok_or("no such packet")?;
            stand.deliver_in_order(ANSWERER, std::slice::from_ref(envelope))?;
            let given = stand.requests(ANSWERER)?;
            let bodies = given
                .iter()
                .all(|event| matches!(&event.detail, Detail::Request { body, .. } if *body == request.body));
            stand.check(
                &["S-015", "P-005", "L-034"],
                "3.2, 3.6",
                &format!(
                    "of the packets {order:?} only the last to come has the request executed, with the whole body"
                ),
                &format!("{} requests after {sent} packets", given.len()),
                given.len() == usize::from(sent == count) && bodies,
            )?;
            for event in &given {
                stand.answer(ANSWERER, event)?;
            }
        }
        stand.settle()?;
        stand.plain_messages(ASKER)?;
    }
    let request = stand.lamp_request(AT_MOST_ONCE, 9, &rest)?;
    let payloads = packets(&Message::Request(request).write());
    let transfer = stand.plain_open(ASKER, ANSWERER, LAMP, 3)?;
    for (packet, payload) in (1..).zip(payloads.iter().take(2)) {
        stand.plain_packet((ASKER, ANSWERER), transfer, packet, false, payload)?;
    }
    stand.settle()?;
    stand.new_session(ASKER)?;
    let given = stand.requests(ANSWERER)?.len();
    let answers = stand.plain_messages(ASKER)?;
    stand.check(
        &["P-005"],
        "3.2",
        "a request cut off by a new session of its sender is discarded",
        &came(given, &answers),
        given == 0 && answers.is_empty(),
    )?;
    stand.finish()
}

/// A response that takes more packets than the requester takes becomes the error `response_too_long`.
///
/// Requirement: S-016
/// Requirement: P-019
/// Requirement: S-017
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_that_does_not_fit_becomes_an_error() -> Result<(), Failure> {
    let test = test_name!("a_response_that_does_not_fit_becomes_an_error");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let two_packets = FIRST_PACKET_OF_RESPONSE + MAX_PAYLOAD_LENGTH;
    let cases = [
        (1, 0, true),
        (1, FIRST_PACKET_OF_RESPONSE, true),
        (1, FIRST_PACKET_OF_RESPONSE + 1, false),
        (2, two_packets, true),
        (2, two_packets + 1, false),
        (LONGEST_RESPONSE + 1, two_packets, true),
    ];
    for (number, (max_response_length, length, fits)) in (1..).zip(cases) {
        let body = lamp_body(AT_MOST_ONCE, b"on");
        let request = stand.plain_request(ASKER, ANSWERER, number, max_response_length, &body)?;
        stand.asks(LAMP, &request)?;
        let response = vec![0xA5; length];
        let mut observed = String::new();
        let mut taken = !fits;
        for event in stand.requests(ANSWERER)? {
            let Detail::Request { request, .. } = event.detail else { continue };
            let (status, held) = stand.respond(ANSWERER, request, &response)?;
            observed = format!("{status:?}, taken: {held}");
            taken = status == OK && held;
        }
        stand.check(
            &["S-016"],
            "3.6",
            &format!("a response of {length} bytes is taken for {max_response_length} data packets: {fits}"),
            &observed,
            taken == fits && observed.starts_with(&format!("{OK:?}")),
        )?;
        stand.settle()?;
        let expected = if fits {
            Message::response(request.exchange, &response)
        } else {
            Message::error(request.exchange, code::RESPONSE_TOO_LONG)
        };
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &["S-016", "P-019", "S-017"],
            "3.6",
            "the requester gets the response if it fits, and response_too_long if not",
            &told(&answers),
            answers == [expected],
        )?;
        let (executed, again) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-008"],
            "3.6",
            "a copy brings the same answer",
            &came(executed, &again),
            executed == 0 && again == answers,
        )?;
    }
    stand.finish()
}

/// A response longer than the library can send leaves the request waiting for another answer.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_too_long_to_send_leaves_the_request() -> Result<(), Failure> {
    let test = test_name!("a_response_too_long_to_send_leaves_the_request");
    let mut setup = everything();
    setup.limits.longest_message_sent = 1;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let request = stand.plain_request(ASKER, ANSWERER, 1, LONGEST_RESPONSE, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.asks(LAMP, &request)?;
    let given = stand.requests(ANSWERER)?;
    for event in &given {
        let Detail::Request { request, .. } = event.detail else { continue };
        let (status, _) = stand.respond(ANSWERER, request, &[0; FIRST_PACKET_OF_RESPONSE + 1])?;
        stand.check(
            &[],
            "3.6",
            "a response of two data packets is too long where longest_message_sent is one",
            &format!("{status:?}"),
            status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_TOO_LONG,
        )?;
        stand.answer(ANSWERER, event)?;
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let expected = [Message::response(request.exchange, &answer_to(&request.body))];
    stand.check(
        &[],
        "3.6",
        "the request still waits, and a shorter response answers it",
        &told(&answers),
        answers == expected,
    )?;
    stand.finish()
}

/// A protocol that is not defined, that the device answers no requests in, that does not use the form, or
/// that the device does not take from the requester brings silence.
///
/// Requirement: S-018
/// Requirement: S-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_protocol_that_is_not_taken_is_met_with_silence() -> Result<(), Failure> {
    /// Numbers that no device of the test defines: 0, unassigned, and for private use.
    const UNDEFINED: [u16; 3] = [0, 0x0004, 0xF0FF];
    let test = test_name!("a_protocol_that_is_not_taken_is_met_with_silence");
    let mut stand = Stand::plain_asker(test, SEED, taking(0))?;
    let status = stand.set_taken_from(ANSWERER, cpb_application_protocols_tests::stand::SENSOR, ASKER, false)?;
    stand.sent("cpb_protocols_set_taken_from", status)?;
    let silent = [LAMP, FILES, cpb_application_protocols_tests::stand::SENSOR];
    for (number, protocol) in (1..).zip(UNDEFINED.into_iter().chain(silent)) {
        let request = stand.lamp_request(IDEMPOTENT, number, b"on")?;
        let answers = stand.asks(protocol, &request)?;
        let executed = stand.requests(ANSWERER)?.len();
        stand.check(
            &["S-018", "S-026"],
            "3.6, 5",
            &format!("a request in the protocol {protocol:#06x} gets nothing"),
            &came(executed, &answers),
            executed == 0 && answers.is_empty(),
        )?;
    }
    stand.finish()
}

/// Only what the text names decides: any identifier above the threshold is taken, whatever its boot count
/// and its number are.
///
/// Requirement: P-008
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn identifiers_are_only_compared() -> Result<(), Failure> {
    let test = test_name!("identifiers_are_only_compared");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let last = u32::MAX;
    let identifiers = [(0, 0), (0, last), (1, 0), (1, 5), (1, 900), (77, 3), (last, 0), (last, last)];
    for (boot_count, exchange_number) in identifiers {
        let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
        let request = Request { exchange: ExchangeId::new(boot_count, exchange_number), ..request };
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["P-008"],
            "3.3",
            &format!("the request {} above all before it is executed", request.exchange),
            &came(executed, &answers),
            executed == 1 && answers == [Message::response(request.exchange, &answer_to(&request.body))],
        )?;
    }
    stand.finish()
}

/// Far more exchanges than the core has places for transfers: each is executed and answered.
///
/// Requirement: L-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_long_run_of_requests_never_fills_the_core() -> Result<(), Failure> {
    const EXCHANGES: u32 = 100;
    let test = test_name!("a_long_run_of_requests_never_fills_the_core");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    for number in 1..=EXCHANGES {
        let mode = if number % 2 == 0 { AT_MOST_ONCE } else { IDEMPOTENT };
        let request = stand.lamp_request(mode, number, b"on")?;
        let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
        stand.check(
            &["L-014"],
            "3.6, 7.3",
            "every request is executed and answered, however many went before",
            &format!("request {number}: {}", came(executed, &answers)),
            executed == 1 && answers.len() == 1,
        )?;
    }
    let places = limits().max_request_records;
    stand.check(&[], "3.7", "there were more requests than records", &places.to_string(), places < EXCHANGES)?;
    stand.finish()
}
