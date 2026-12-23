// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a requester sends and which outcome it gives its application (application-protocols.md 3.5, 3.9).
//! The library asks, and a device of another maker answers.

use cpb_application_protocols_sys::{
    cpb_exchange_cause_kind, cpb_exchange_outcome, cpb_protocols_log_cause, cpb_protocols_status, cpb_request_execution,
};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, ExchangeId, MAX_DIAGNOSTIC_LENGTH, MAX_PAYLOAD_LENGTH, Message, REQUEST_HEADER_LENGTH, Request,
    TransferName, code, hex, packet_count, packets,
};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, IDEMPOTENT};
use cpb_application_protocols_tests::scenes::{
    ANSWERER, ASKER, MODES, THIRD, ended_with, lamp_body, told, told_outcome,
};
use cpb_application_protocols_tests::stand::{FILES, LAMP, LONGEST_RESPONSE, OK, SENSOR, Stand, everything};
use cpb_application_protocols_tests::test_name;
use cpb_application_protocols_tests::wire::Taken;
use cpb_conformance::Failure;
use cpb_conformance::catalog::start_from_older_records;

/// The seed of every run in this file.
const SEED: u64 = 0x5245_5155;
/// Time that passes while an exchange waits, in milliseconds.
const LONG_TIME: u64 = 3_600_000;

type Outcome = cpb_exchange_outcome;
type Status = cpb_protocols_status;

/// The bytes of every message a member of another maker took and the test has not read yet.
fn taken_bytes(stand: &mut Stand, party: usize) -> Result<Vec<Vec<u8>>, Failure> {
    Ok(stand.plain_taken(party)?.iter().map(Taken::bytes).collect())
}

/// Messages in hexadecimal digits, for a result line.
fn shown(messages: &[Vec<u8>]) -> String {
    messages.iter().map(|bytes| hex(bytes)).collect::<Vec<_>>().join("; ")
}

/// The fields of a request: the exchange of the current session, the boot count of the responder, the
/// length of the response and the body, in as many data packets as the setup packet states.
///
/// Requirement: P-011
/// Requirement: S-002
/// Requirement: S-003
/// Requirement: P-003
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_has_the_fields_of_its_exchange() -> Result<(), Failure> {
    let test = test_name!("a_request_has_the_fields_of_its_exchange");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    stand.new_session(ANSWERER)?;
    let longest = stand.longest_request_body(ASKER)?;
    let allowed = usize::try_from(LONGEST_RESPONSE).unwrap_or(0) * MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH;
    stand.check(&[], "3.1", "the longest body fills the longest request", &longest.to_string(), longest == allowed)?;
    let first_packet = MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH;
    for length in [0, 1, first_packet - 1, first_packet, first_packet + 1, longest] {
        let body: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        let exchange = stand.sends_lamp(2, &body)?;
        stand.settle()?;
        let taken = stand.plain_taken(ANSWERER)?;
        let expected = Message::Request(Request {
            exchange: ExchangeId::new(stand.state(ASKER)?.boot_count, exchange.exchange_number),
            responder_boot_count: stand.state(ANSWERER)?.boot_count,
            max_response_length: 2,
            body,
        })
        .write();
        let [transfer] = taken.as_slice() else {
            return stand.check(
                &["S-002"],
                "3.2",
                "one transfer carries the request",
                &format!("{}", taken.len()),
                false,
            );
        };
        stand.check(
            &["P-011", "S-002"],
            "3.1, 3.5",
            &format!("a request with a body of {length} bytes has the fields of its exchange"),
            &hex(&transfer.bytes()),
            transfer.bytes() == expected && transfer.protocol == LAMP,
        )?;
        let count = packet_count(expected.len());
        stand.check(
            &["S-003", "P-003"],
            "3.2",
            "max_transfer_length is not below the number of data packets, each full but the last",
            &format!("max_transfer_length {}, last packet {:?}", transfer.max_transfer_length, transfer.last),
            transfer.max_transfer_length >= count && transfer.last == Some(count),
        )?;
        stand.stop_waiting(ASKER, exchange)?;
    }
    let (status, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &vec![0; longest + 1])?;
    stand.check(
        &[],
        "3.1",
        "a longer body is refused",
        &format!("{status:?}"),
        status == Status::CPB_PROTOCOLS_STATUS_TOO_LONG,
    )?;
    stand.finish()
}

/// Every way to ask, each refused with `expected`, with nothing sent.
fn is_refused(stand: &mut Stand, why: &str, expected: &[Status]) -> Result<(), Failure> {
    stand.settle()?;
    stand.plain_taken(ANSWERER)?;
    let mark = stand.world.mark();
    let statuses = [
        stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(IDEMPOTENT, b"on"))?.0,
        stand.echo(ASKER, ANSWERER, b"ping")?.0,
        stand.ask_description(ASKER, ANSWERER, 1, &[])?.0,
        stand.ask_receipt(ASKER, ANSWERER, TransferName::default())?.0,
    ];
    let asker = cpb_simulator::Participant::Device(stand.position(ASKER)?);
    let sent = stand.world.sent_since(asker, mark).len();
    stand.check(
        &["P-009"],
        "3.5",
        &format!("a request is not sent and the application learns why: {why}"),
        &format!("{statuses:?}, {sent} messages sent"),
        statuses.iter().all(|status| expected.contains(status)) && sent == 0,
    )
}

/// A request is not sent where no answer can come, and the status names the reason.
///
/// Requirement: P-009
/// Requirement: L-041
/// Requirement: L-043
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_is_not_sent_where_no_answer_can_come() -> Result<(), Failure> {
    let test = test_name!("a_request_is_not_sent_where_no_answer_can_come");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    stand.permit(ANSWERER, ASKER, false)?;
    let one_way = [Status::CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED];
    is_refused(&mut stand, "the responder may not send to the requester", &one_way)?;
    stand.permit(ASKER, ANSWERER, false)?;
    is_refused(&mut stand, "no direction is permitted", &[Status::CPB_PROTOCOLS_STATUS_NOT_PERMITTED])?;
    stand.permit(ANSWERER, ASKER, true)?;
    is_refused(&mut stand, "the requester may not send", &[Status::CPB_PROTOCOLS_STATUS_NOT_PERMITTED])?;
    stand.permit(ASKER, ANSWERER, true)?;
    stand.suspend(ANSWERER, true)?;
    let suspended = [Status::CPB_PROTOCOLS_STATUS_PEER_SUSPENDED];
    is_refused(&mut stand, "the responder is suspended", &suspended)?;
    stand.suspend(ANSWERER, false)?;
    stand.suspend(ASKER, true)?;
    is_refused(&mut stand, "the requester is suspended", &[Status::CPB_PROTOCOLS_STATUS_SUSPENDED])?;
    stand.suspend(ASKER, false)?;
    stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?;
    let device = stand.position(ANSWERER)?;
    start_from_older_records(&mut stand.world, test, device)?;
    let copied = [
        Status::CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED,
        Status::CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED,
        Status::CPB_PROTOCOLS_STATUS_NO_PEER_SESSION,
    ];
    is_refused(&mut stand, "the key of the responder is known to be copied", &copied)?;
    stand.finish()
}

/// An exchange that is open when a permission or a session goes is not repeated either.
///
/// Requirement: P-009
/// Requirement: L-042
/// Requirement: L-043
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_copy_is_not_sent_where_no_answer_can_come() -> Result<(), Failure> {
    let test = test_name!("a_copy_is_not_sent_where_no_answer_can_come");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let exchange = stand.sends_lamp(1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.settle()?;
    let first = taken_bytes(&mut stand, ANSWERER)?;
    let steps = ["the permission back is withdrawn", "the responder is suspended"];
    for step in steps {
        let withdrawn = step == "the permission back is withdrawn";
        if withdrawn {
            stand.permit(ANSWERER, ASKER, false)?;
        } else {
            stand.suspend(ANSWERER, true)?;
        }
        let (status, _) = stand.repeat(ASKER, exchange)?;
        stand.settle()?;
        let sent = taken_bytes(&mut stand, ANSWERER)?;
        stand.check(
            &["P-009", "L-042", "L-043"],
            "3.5, B",
            &format!("no copy is sent after {step}"),
            &format!("{status:?}, {} transfers", sent.len()),
            status != OK && sent.is_empty(),
        )?;
        if withdrawn {
            stand.permit(ANSWERER, ASKER, true)?;
        } else {
            stand.suspend(ANSWERER, false)?;
        }
    }
    stand.sends_again(exchange)?;
    stand.settle()?;
    let copies = taken_bytes(&mut stand, ANSWERER)?;
    stand.check(
        &["S-010"],
        "3.5",
        "the exchange went on, and a copy goes out once both directions are permitted again",
        &shown(&copies),
        copies == first && first.len() == 1,
    )?;
    stand.finish()
}

/// Every copy has the bytes of the first one, in a transfer of its own: at once, after a new session of the
/// responder, after a new group state, and after a new session of the requester.
///
/// Requirement: P-012
/// Requirement: S-005
/// Requirement: L-038
/// Requirement: L-039
/// Requirement: L-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn every_copy_has_the_same_bytes() -> Result<(), Failure> {
    let test = test_name!("every_copy_has_the_same_bytes");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let body = [lamp_body(AT_MOST_ONCE, b"on"), vec![9; MAX_PAYLOAD_LENGTH]].concat();
    let exchange = stand.sends_lamp(2, &body)?;
    stand.settle()?;
    let first = taken_bytes(&mut stand, ANSWERER)?;
    let (status, message) = stand.request_message(ASKER, exchange)?;
    stand.check(
        &["P-012"],
        "3.5",
        "the request the library lends is the one it sent",
        &format!("{status:?}: {}", hex(&message)),
        status == OK && first == std::slice::from_ref(&message),
    )?;
    let steps = ["nothing", "a new session of the responder", "a new group state", "a new session of the requester"];
    for (copy, step) in (2..).zip(steps) {
        match step {
            "a new session of the responder" => stand.new_session(ANSWERER)?,
            "a new group state" => {
                stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(b"another name")])?;
            }
            "a new session of the requester" => stand.new_session(ASKER)?,
            _ => {}
        }
        let early = taken_bytes(&mut stand, ANSWERER)?;
        let copies = stand.sends_again(exchange)?;
        stand.settle()?;
        let sent = taken_bytes(&mut stand, ANSWERER)?;
        stand.check(
            &["P-012", "S-005", "S-011", "L-038", "L-039", "L-040"],
            "3.3, 3.5, B",
            &format!("after {step} the library sends a copy when told to, with the same bytes"),
            &format!("{} transfers before the call; copy {copies}: {}", early.len(), shown(&sent)),
            early.is_empty() && copies == copy && sent == first,
        )?;
    }
    stand.answers_plainly(LAMP, &Message::response(exchange, b"done"))?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(
        &["S-010", "L-001"],
        "3.5",
        "the exchange is still open and the response decides it",
        &told_outcome(ended.as_ref()),
        ended
            .as_ref()
            .is_some_and(|ended| ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && ended.response == b"done"),
    )?;
    stand.finish()
}

/// The library sends no copy by itself, however long it waits; an application that stops waiting learns that
/// the outcome is unknown, and an answer after that changes nothing.
///
/// Requirement: S-011
/// Requirement: L-004
/// Requirement: P-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_exchange_without_an_answer_ends_unknown() -> Result<(), Failure> {
    let test = test_name!("an_exchange_without_an_answer_ends_unknown");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let exchange = stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?;
    stand.settle()?;
    let first = stand.plain_taken(ANSWERER)?.len();
    let position = stand.position(ASKER)?;
    let later = stand.world.now.saturating_add(LONG_TIME);
    stand.world.tell_time(position, later)?;
    stand.settle()?;
    let copies = stand.plain_taken(ANSWERER)?.len();
    stand.check(
        &["S-011"],
        "3.5",
        "one copy is sent and no other while nobody asks for it",
        &format!("{first} and later {copies} transfers"),
        first == 1 && copies == 0,
    )?;
    stand.sends_again(exchange)?;
    stand.settle()?;
    let (status, copies, cause) = stand.stop_waiting(ASKER, exchange)?;
    stand.check(
        &["L-004"],
        "3.5",
        "the application stops waiting after two copies, and nothing was reported meanwhile",
        &format!("{status:?}, {copies} copies, {cause:?}"),
        status == OK && copies == 2 && cause.kind == cpb_exchange_cause_kind::CPB_EXCHANGE_CAUSE_NONE,
    )?;
    stand.logs(ASKER)?;
    stand.answers_plainly(LAMP, &Message::response(exchange, b"late"))?;
    let (ended, logs) = (stand.outcome(ASKER, exchange)?, stand.logs(ASKER)?);
    stand.check(
        &["P-014", "L-004"],
        "3.5",
        "a late response is discarded",
        &told_outcome(ended.as_ref()),
        ended.is_none(),
    )?;
    stand.check_recommended(
        &["P-014"],
        "3.5",
        "the discarded response is logged",
        &format!("{logs:?}"),
        logs.iter().any(|log| log.cause == cpb_protocols_log_cause::CPB_PROTOCOLS_LOG_NO_SUCH_EXCHANGE),
    )?;
    let not_held = Status::CPB_PROTOCOLS_STATUS_NOT_HELD;
    let after = [
        stand.repeat(ASKER, exchange)?.0,
        stand.stop_waiting(ASKER, exchange)?.0,
        stand.request_message(ASKER, exchange)?.0,
    ];
    stand.check(
        &[],
        "3.5",
        "the library no longer holds the exchange",
        &format!("{after:?}"),
        after == [not_held; 3],
    )?;
    stand.finish()
}

/// The first answer decides; each later one, equal or not, is discarded.
///
/// Requirement: S-010
/// Requirement: S-012
/// Requirement: P-014
/// Requirement: L-001
/// Requirement: L-002
/// Requirement: L-032
/// Requirement: P-016
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_first_answer_decides() -> Result<(), Failure> {
    let test = test_name!("the_first_answer_decides");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    for response_first in [true, false] {
        let exchange = stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        let mut answers = [Message::response(exchange, b"yes"), Message::error(exchange, code::BUSY)];
        if !response_first {
            answers.reverse();
        }
        let mut outcomes = Vec::new();
        for answer in answers.iter().chain(&answers) {
            stand.answers_plainly(LAMP, answer)?;
            outcomes.push(stand.outcome(ASKER, exchange)?);
        }
        let expected =
            if response_first { Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE } else { Outcome::CPB_EXCHANGE_OUTCOME_ERROR };
        let sent = stand.plain_messages(ANSWERER)?;
        stand.check(
            &["S-012", "P-014", "L-001", "L-002", "L-032", "P-016"],
            "3.5",
            "the first answer decides the exchange, the three after it bring no event and no message",
            &format!("{outcomes:?}; sent back: {}", told(&sent)),
            outcomes.first().is_some_and(|first| ended_with(first.as_ref(), expected))
                && outcomes.iter().skip(1).all(Option::is_none)
                && sent.is_empty(),
        )?;
    }
    stand.finish()
}

/// Only the device that was asked, in the protocol it was asked in, with the identifier of the exchange,
/// answers it.
///
/// Requirement: S-010
/// Requirement: S-012
/// Requirement: P-014
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_answer_from_elsewhere_does_not_decide() -> Result<(), Failure> {
    let test = test_name!("an_answer_from_elsewhere_does_not_decide");
    let mut stand = Stand::new(test, SEED, vec![Some(everything()), None, None])?;
    let exchange = stand.sends_lamp(1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.settle()?;
    let ExchangeId { boot_count, exchange_number } = exchange;
    let next = ExchangeId::new(boot_count, exchange_number.saturating_add(1));
    let earlier = ExchangeId::new(boot_count.saturating_sub(1), exchange_number);
    let cases = [
        (THIRD, LAMP, exchange, "another device"),
        (ANSWERER, SENSOR, exchange, "another protocol"),
        (ANSWERER, DEVICE_DESCRIPTION, exchange, "Device Description"),
        (ANSWERER, FILES, exchange, "a protocol without the form"),
        (ANSWERER, LAMP, next, "another number"),
        (ANSWERER, LAMP, earlier, "another boot count"),
    ];
    for (sender, protocol, id, what) in cases {
        for answer in [Message::response(id, b"forged"), Message::error(id, code::BUSY)] {
            stand.plain_message(sender, ASKER, protocol, &answer)?;
        }
        let events = stand.events(ASKER)?;
        stand.check(
            &["S-012", "P-014"],
            "3.5, 9.2",
            &format!("an answer from {what} is discarded"),
            &format!("{events:?}"),
            events.is_empty(),
        )?;
    }
    stand.answers_plainly(LAMP, &Message::response(exchange, b"true"))?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(
        &["S-012"],
        "3.5",
        "the response of the responder then decides",
        &told_outcome(ended.as_ref()),
        ended.as_ref().is_some_and(|ended| ended.response == b"true"),
    )?;
    stand.finish()
}

/// An answer that breaks the form, or whose transfer may be longer than the requester takes, is not
/// understood, and decides the exchange.
///
/// Requirement: L-003
/// Requirement: S-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_answer_that_breaks_the_form_is_not_understood() -> Result<(), Failure> {
    let test = test_name!("an_answer_that_breaks_the_form_is_not_understood");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let long = vec![3; MAX_PAYLOAD_LENGTH];
    for case in 0..4 {
        let exchange = stand.sends_lamp(2, &lamp_body(IDEMPOTENT, b"on"))?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        let response = Message::response(exchange, &long).write();
        let error = Message::error(exchange, code::BUSY).write();
        let without_code: Vec<u8> = error.iter().take(error.len() - 2).copied().collect();
        let half_a_code: Vec<u8> = error.iter().take(error.len() - 1).copied().collect();
        let (short, rest) = response.split_at(MAX_PAYLOAD_LENGTH - 1);
        let (what, longest, payloads) = match case {
            0 => ("an error without a code", 1, vec![without_code]),
            1 => ("an error with half a code", 1, vec![half_a_code]),
            2 => ("a response whose first of two packets is not full", 2, vec![short.to_vec(), rest.to_vec()]),
            _ => ("a response of two packets in a transfer of three", 3, packets(&response)),
        };
        stand.plain_payloads((ANSWERER, ASKER), LAMP, longest, &payloads)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["L-003", "S-038"],
            "3.5, 7.3",
            &format!("{what} has the outcome response not understood"),
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD),
        )?;
        stand.answers_plainly(LAMP, &Message::response(exchange, b"again"))?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["S-012"],
            "3.5",
            "and nothing decides the exchange after it",
            &told_outcome(ended.as_ref()),
            ended.is_none(),
        )?;
    }
    stand.finish()
}

/// Each code says whether the request was executed, as the table of Section 3.9 does.
///
/// Requirement: L-002
/// Requirement: L-015
/// Requirement: L-016
/// Requirement: L-017
/// Requirement: L-018
/// Requirement: L-019
/// Requirement: L-020
/// Requirement: L-021
/// Requirement: L-022
/// Requirement: L-023
/// Requirement: L-024
/// Requirement: L-025
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_error_tells_whether_the_request_was_executed() -> Result<(), Failure> {
    /// A code that no version of the form assigns yet.
    const UNASSIGNED: u16 = 0x000A;
    const YES: cpb_request_execution = cpb_request_execution::CPB_REQUEST_EXECUTION_EXECUTED;
    const POSSIBLY: cpb_request_execution = cpb_request_execution::CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED;
    const NO: cpb_request_execution = cpb_request_execution::CPB_REQUEST_EXECUTION_NOT_EXECUTED;
    let test = test_name!("an_error_tells_whether_the_request_was_executed");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let table = [
        ("L-015", code::MALFORMED_REQUEST, NO),
        ("L-016", code::NOT_SUPPORTED, NO),
        ("L-017", code::NOT_ALLOWED, NO),
        ("L-018", code::REQUEST_TOO_LONG, NO),
        ("L-019", code::BUSY, NO),
        ("L-020", code::RESPONSE_TOO_LONG, POSSIBLY),
        ("L-021", code::EXECUTION_FAILED, POSSIBLY),
        ("L-022", code::RESPONSE_NOT_KEPT, YES),
        ("L-024", 0, POSSIBLY),
        ("L-024", UNASSIGNED, POSSIBLY),
        ("L-024", code::PROTOCOL_SPECIFIC_FIRST - 1, POSSIBLY),
        ("L-025", code::PROTOCOL_SPECIFIC_FIRST, POSSIBLY),
        ("L-025", u16::MAX, POSSIBLY),
    ];
    for (row, error_code, execution) in table {
        let ended = stand.is_answered_with(1, |exchange| Message::error(exchange, error_code))?;
        stand.check(
            &["L-002", row],
            "3.9",
            &format!("the code {error_code:#06x} means {execution:?}"),
            &told_outcome(ended.as_ref()),
            ended.is_some_and(|ended| {
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR
                    && ended.error_code == error_code
                    && ended.execution == execution
            }),
        )?;
    }
    for copies in [1, 2] {
        let exchange = stand.sends_lamp(1, &lamp_body(AT_MOST_ONCE, b"on"))?;
        stand.settle()?;
        for _ in 1..copies {
            stand.sends_again(exchange)?;
            stand.settle()?;
        }
        stand.answers_plainly(LAMP, &Message::error(exchange, code::OUTCOME_UNKNOWN))?;
        let ended = stand.outcome(ASKER, exchange)?;
        let execution = ended.as_ref().map(|ended| ended.execution);
        stand.check(
            &["L-023"],
            "3.9",
            &format!("after {copies} copies, outcome_unknown does not say the request was executed; after two it says that it may have been"),
            &told_outcome(ended.as_ref()),
            execution == Some(POSSIBLY) || (copies == 1 && execution == Some(NO)),
        )?;
    }
    stand.finish()
}

/// A diagnostic that is too long or not UTF-8 is ignored and the code used; any other is given as it came,
/// and changes nothing else.
///
/// Requirement: S-021
/// Requirement: P-030
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_code_decides_and_not_the_diagnostic() -> Result<(), Failure> {
    let test = test_name!("the_code_decides_and_not_the_diagnostic");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let longest = vec![b'x'; MAX_DIAGNOSTIC_LENGTH];
    let cases: [(&[u8], &[u8]); 6] = [
        (b"", b""),
        (b"executed", b"executed"),
        (&longest, &longest),
        (&[b'x'; MAX_DIAGNOSTIC_LENGTH + 1], b""),
        (&[0xC3], b""),
        (&[0xED, 0xA0, 0x80], b""),
    ];
    for (sent, given) in cases {
        let ended = stand.is_answered_with(1, |exchange| Message::Error {
            exchange,
            code: code::BUSY,
            diagnostic: sent.to_vec(),
        })?;
        stand.check(
            &["S-021", "P-030"],
            "3.9",
            &format!("the code busy decides with a diagnostic of {} bytes", sent.len()),
            &told_outcome(ended.as_ref()),
            ended.is_some_and(|ended| {
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR
                    && ended.error_code == code::BUSY
                    && ended.execution == cpb_request_execution::CPB_REQUEST_EXECUTION_NOT_EXECUTED
                    && ended.diagnostic == given
            }),
        )?;
    }
    stand.finish()
}

/// Responses of every length up to the one the request states are taken whole, in whatever order their data
/// packets come.
///
/// Requirement: P-010
/// Requirement: P-004
/// Requirement: P-005
/// Requirement: P-045
/// Requirement: L-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_of_the_stated_length_is_taken() -> Result<(), Failure> {
    let test = test_name!("a_response_of_the_stated_length_is_taken");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let longest = usize::try_from(LONGEST_RESPONSE).unwrap_or(0) * MAX_PAYLOAD_LENGTH - 9;
    for length in [0, 1, MAX_PAYLOAD_LENGTH - 9, MAX_PAYLOAD_LENGTH - 8, longest] {
        for backwards in [false, true] {
            let exchange = stand.sends_lamp(LONGEST_RESPONSE, &lamp_body(IDEMPOTENT, b"on"))?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            let body: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
            let payloads = packets(&Message::response(exchange, &body).write());
            stand.plain_payloads((ANSWERER, ASKER), LAMP, LONGEST_RESPONSE, &payloads)?;
            let mut setup_packet = stand.take_from(ANSWERER)?;
            let mut data = setup_packet.split_off(1);
            if backwards {
                data.reverse();
            }
            let final_packet = data.split_off(data.len().saturating_sub(1));
            stand.deliver_in_order(ASKER, &setup_packet)?;
            stand.deliver_in_order(ASKER, &data)?;
            let early = stand.outcome(ASKER, exchange)?;
            stand.deliver_in_order(ASKER, &final_packet)?;
            let ended = stand.outcome(ASKER, exchange)?;
            stand.check(
                &["P-010", "P-005", "P-045", "L-034"],
                "3.2, 3.5, 7.3",
                &format!("a response with a body of {length} bytes is taken when its last missing packet comes"),
                &format!("before: {}; after: {}", told_outcome(early.as_ref()), told_outcome(ended.as_ref())),
                early.is_none() && ended.is_some_and(|ended| ended.response == body),
            )?;
        }
    }
    let exchange = stand.sends_lamp(2, &lamp_body(IDEMPOTENT, b"on"))?;
    stand.settle()?;
    let mut payloads = packets(&Message::response(exchange, &[1; MAX_PAYLOAD_LENGTH - 9]).write());
    payloads.push(Vec::new());
    stand.plain_payloads((ANSWERER, ASKER), LAMP, 2, &payloads)?;
    stand.settle()?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(
        &["P-004"],
        "3.2",
        "a response whose last packet carries nothing after a full one is taken",
        &told_outcome(ended.as_ref()),
        ended.is_some_and(|ended| ended.response == [1; MAX_PAYLOAD_LENGTH - 9]),
    )?;
    stand.finish()
}

/// The application learns with the outcome what the core reported while the exchange was open.
///
/// Requirement: P-015
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_application_learns_what_the_core_reported() -> Result<(), Failure> {
    type Kind = cpb_exchange_cause_kind;
    let test = test_name!("the_application_learns_what_the_core_reported");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let restarted = Kind::CPB_EXCHANGE_CAUSE_TRANSFERS_RESTARTED;
    let cut = Kind::CPB_EXCHANGE_CAUSE_RESPONSE_CUT;
    let steps = [
        ("a new session of the responder", vec![Kind::CPB_EXCHANGE_CAUSE_PEER_RESTARTED]),
        ("a new session of the requester", vec![restarted, Kind::CPB_EXCHANGE_CAUSE_PEER_RESTARTED]),
        ("a new group state", vec![restarted]),
        ("the suspension of the responder", vec![Kind::CPB_EXCHANGE_CAUSE_PEER_SUSPENDED]),
        ("a response cut off", vec![cut, Kind::CPB_EXCHANGE_CAUSE_PEER_RESTARTED]),
    ];
    for (step, kinds) in steps {
        let exchange = stand.sends_lamp(2, &lamp_body(IDEMPOTENT, b"on"))?;
        stand.settle()?;
        match step {
            "a new session of the responder" => stand.new_session(ANSWERER)?,
            "a new session of the requester" => stand.new_session(ASKER)?,
            "a new group state" => {
                stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(b"another name")])?;
            }
            "the suspension of the responder" => stand.suspend(ANSWERER, true)?,
            _ => {
                let start = Message::response(exchange, &[0; MAX_PAYLOAD_LENGTH]).write();
                let first = packets(&start).first().cloned().unwrap_or_default();
                let transfer = stand.plain_open(ANSWERER, ASKER, LAMP, 2)?;
                stand.plain_packet((ANSWERER, ASKER), transfer, 1, false, &first)?;
                stand.settle()?;
                stand.new_session(ANSWERER)?;
            }
        }
        let early = stand.outcome(ASKER, exchange)?;
        let (status, _, cause) = stand.stop_waiting(ASKER, exchange)?;
        stand.check(
            &["S-010"],
            "3.5",
            &format!("{step} does not end the exchange"),
            &format!("{}, {status:?}", told_outcome(early.as_ref())),
            early.is_none() && status == OK,
        )?;
        stand.check_recommended(
            &["P-015"],
            "3.5",
            &format!("the outcome comes with its cause: {step}"),
            &format!("{cause:?}"),
            kinds.contains(&cause.kind),
        )?;
        if step == "the suspension of the responder" {
            stand.suspend(ANSWERER, false)?;
        }
    }
    stand.finish()
}

/// No answer goes out to a response, an error or a notification, even one that belongs to nothing or breaks
/// the form.
///
/// Requirement: P-016
/// Requirement: P-006
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn nothing_answers_an_answer() -> Result<(), Failure> {
    let test = test_name!("nothing_answers_an_answer");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let id = ExchangeId::new(stand.state(ANSWERER)?.boot_count, 1);
    let notification = Message::Notification { exchange: ExchangeId::new(1, 1), body: b"news".to_vec() };
    let messages = [
        Message::response(id, b"").write(),
        Message::error(id, code::MALFORMED_REQUEST).write(),
        notification.write(),
        Message::error(id, 0).write().into_iter().take(9).collect(),
    ];
    let protocols = [LAMP, SENSOR, 1, 2, 3, FILES, 0xF0FF];
    for protocol in protocols {
        for bytes in &messages {
            stand.plain_bytes(ASKER, ANSWERER, protocol, bytes)?;
        }
        let sent = stand.plain_taken(ASKER)?;
        stand.check(
            &["P-016"],
            "3.5",
            &format!(
                "nothing is sent in answer to responses, errors and notifications in the protocol {protocol:#06x}"
            ),
            &format!("{sent:?}"),
            sent.is_empty(),
        )?;
    }
    stand.finish()
}

/// A requester that restarts goes on with the exchange from the request it had stored: the copy has the same
/// bytes, and the response to it decides the exchange.
///
/// Requirement: L-036
/// Requirement: S-005
/// Requirement: P-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_restarted_requester_goes_on_with_its_request() -> Result<(), Failure> {
    let test = test_name!("a_restarted_requester_goes_on_with_its_request");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    for mode in MODES {
        let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
        let (_, message) = stand.request_message(ASKER, exchange)?;
        stand.settle()?;
        let first = taken_bytes(&mut stand, ANSWERER)?;
        stand.restart(ASKER)?;
        let (status, resumed) = stand.resume(ASKER, ANSWERER, LAMP, &message)?;
        stand.sent("cpb_protocols_resume_request", status)?;
        stand.settle()?;
        let sent = taken_bytes(&mut stand, ANSWERER)?;
        stand.check(
            &["L-036", "S-005", "P-012"],
            "3.3, 3.5, B",
            "the copy after the restart has the bytes and the identifier of the first",
            &format!("{resumed}: {}", shown(&sent)),
            resumed == exchange && sent == first && first.len() == 1,
        )?;
        stand.answers_plainly(LAMP, &Message::response(exchange, b"done"))?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["L-036"],
            "3.5, B",
            "the response decides the exchange",
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE),
        )?;
    }
    let current = Message::Request(stand.plain_request(ASKER, ANSWERER, 900, 1, b"")?).write();
    let cut: Vec<u8> = current.iter().take(REQUEST_HEADER_LENGTH - 1).copied().collect();
    let answer = Message::response(ExchangeId::new(1, 1), &[0; REQUEST_HEADER_LENGTH]).write();
    for (what, bytes) in [("a part of a request", cut), ("a response", answer)] {
        let (status, _) = stand.resume(ASKER, ANSWERER, LAMP, &bytes)?;
        stand.check(&[], "3.5", &format!("{what} is not resumed"), &format!("{status:?}"), status != OK)?;
    }
    stand.finish()
}

/// Protocols made while a session runs do not know its exchange numbers and send nothing new in it.
///
/// Requirement: S-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn protocols_made_in_a_running_session_ask_in_the_next() -> Result<(), Failure> {
    let test = test_name!("protocols_made_in_a_running_session_ask_in_the_next");
    let mut stand = Stand::running(test, SEED, vec![Some(everything()), None])?;
    stand.new_session(ANSWERER)?;
    let (request, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(IDEMPOTENT, b"on"))?;
    let (notification, _) = stand.notify(ASKER, ANSWERER, LAMP, b"news")?;
    let refused = Status::CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE;
    stand.check(
        &["S-004"],
        "3.3",
        "no exchange begins in a session whose exchange numbers are not known",
        &format!("a request: {request:?}, a notification: {notification:?}"),
        request == refused && notification == refused,
    )?;
    stand.new_session(ASKER)?;
    stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?;
    stand.finish()
}

/// Arguments the header excludes are refused, and nothing is sent.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_with_a_wrong_argument_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_request_with_a_wrong_argument_is_refused");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let mark = stand.world.mark();
    let (invalid, unknown) =
        (Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT, Status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL);
    let cases = [
        (LAMP, 0, invalid, "a response of no packet"),
        (LAMP, LONGEST_RESPONSE + 1, invalid, "a response longer than the definition says"),
        (FILES, 1, unknown, "a protocol without the form"),
        (0xF0FF, 1, unknown, "a protocol that is not defined"),
    ];
    for (protocol, longest, expected, what) in cases {
        let (status, _) = stand.request(ASKER, ANSWERER, protocol, longest, b"")?;
        stand.check(&[], "3.5, 7.3", &format!("{what} is refused"), &format!("{status:?}"), status == expected)?;
    }
    let asker = cpb_simulator::Participant::Device(stand.position(ASKER)?);
    let sent = stand.world.sent_since(asker, mark).len();
    stand.check(&[], "3.5", "nothing was sent", &sent.to_string(), sent == 0)?;
    stand.finish()
}

/// Exchanges fill their places and free them, and the identifiers go on growing.
///
/// Requirement: S-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn exchanges_have_as_many_places_as_the_limit_says() -> Result<(), Failure> {
    const ROUNDS: usize = 5;
    let test = test_name!("exchanges_have_as_many_places_as_the_limit_says");
    let setup = everything();
    let places = usize::try_from(setup.limits.max_exchanges).unwrap_or(0);
    let mut stand = Stand::plain_answerer(test, SEED, setup)?;
    for _ in 0..ROUNDS {
        let mut open = Vec::new();
        for _ in 0..places {
            open.push(stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?);
            stand.settle()?;
        }
        let (status, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(IDEMPOTENT, b"on"))?;
        stand.check(
            &[],
            "3.5",
            "with every place taken, a further request is refused",
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_NO_ROOM,
        )?;
        stand.plain_messages(ANSWERER)?;
        for (number, exchange) in open.into_iter().enumerate() {
            if number % 2 == 0 {
                stand.answers_plainly(LAMP, &Message::response(exchange, b"done"))?;
                let ended = stand.outcome(ASKER, exchange)?;
                stand.check(
                    &["L-001"],
                    "3.5",
                    "each exchange has its response",
                    &told_outcome(ended.as_ref()),
                    ended.is_some(),
                )?;
            } else {
                stand.stop_waiting(ASKER, exchange)?;
            }
        }
    }
    stand.finish()
}
