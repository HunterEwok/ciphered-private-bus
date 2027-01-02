// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The source of an object (object-transfer.md 3, 4): how the library answers the reads of a device of
//! another maker, offers an object to it and takes its results.

use cpb_application_protocols_sys::{
    cpb_exchange_outcome, cpb_object_offer_answer, cpb_object_operation, cpb_object_result, cpb_protocols_log_cause,
    cpb_protocols_status,
};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, Request, code, hex};
use cpb_application_protocols_tests::object_calls::{Offer, hash_length, object_hash, read_offer_answer};
use cpb_application_protocols_tests::object_scenes::{Held, Shelf, content_of, with_objects};
use cpb_application_protocols_tests::objects::{
    Asked, MAX_TEXT_LENGTH, OBJECT_NOT_AVAILABLE, OBJECT_TRANSFER, RANGE_NOT_SATISFIABLE, answer, ending, operation,
    range_body, range_of_packets,
};
use cpb_application_protocols_tests::protocols::ObjectSetup;
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, code_of, ended_with, told, told_outcome};
use cpb_application_protocols_tests::stand::{LONGEST_RESPONSE, OK, Stand};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_sys::cpb_diagnostics_mode;

/// The seed of every run in this file.
const SEED: u64 = 0x534F_5552;
/// The length of the object of most tests: more than one data packet and less than two.
const LENGTH: usize = 1500;
/// The most bytes of a range in one data packet.
const ONE_PACKET: usize = range_of_packets(1);
/// A range as long as the object of most tests, in data packets.
const TWO_PACKETS: u32 = 2;
/// The bytes of a request and of a response before their bodies.
const REQUEST_HEADER: usize = 17;
const RESPONSE_HEADER: usize = 9;

type Status = cpb_protocols_status;
type Outcome = cpb_exchange_outcome;
type Answer = cpb_object_offer_answer;
type Ending = cpb_object_result;

/// A request of Object Transfer from the asker of another maker.
fn request_of(stand: &mut Stand, number: u32, packets: u32, body: &[u8]) -> Result<Request, Failure> {
    stand.plain_request(ASKER, ANSWERER, number, packets, body)
}

/// Sends a read and serves it from `shelf`: the answers.
fn read_from(stand: &mut Stand, shelf: &Shelf, request: &Request) -> Result<Vec<Message>, Failure> {
    let mut answers = stand.asks(OBJECT_TRANSFER, request)?;
    stand.serve_objects(ANSWERER, shelf)?;
    answers.extend(stand.plain_messages(ASKER)?);
    Ok(answers)
}

/// The length as the protocol carries it.
fn as_length(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// A read gets the length of the object and its bytes from the offset on: as many as were asked for and there
/// are, none at the end of the object, and at least one before it.
///
/// Requirement: OP-005
/// Requirement: OP-007
/// Requirement: OS-008
/// Requirement: OS-010
/// Requirement: OS-011
/// Requirement: OS-012
/// Requirement: OS-013
/// Requirement: OS-021
/// Requirement: OS-023
/// Requirement: OL-014
/// Requirement: OL-025
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_read_gets_the_bytes_from_its_offset_on() -> Result<(), Failure> {
    let test = test_name!("a_read_gets_the_bytes_from_its_offset_on");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let contents = [content_of(LENGTH), content_of(1), Vec::new(), content_of(ONE_PACKET)];
    let mut number = 0;
    for content in &contents {
        let shelf = Shelf::of(&[content])?;
        let object = object_hash(content)?;
        let length = content.len();
        for offset in [0, 1, length / 2, length.saturating_sub(1), length] {
            if offset > length {
                continue;
            }
            for asked in [1, 2, 1000, u32::MAX] {
                number += 1;
                let body = Asked::read_of(&object, as_length(offset), asked).write();
                let request = request_of(&mut stand, number, TWO_PACKETS, &body)?;
                let answers = read_from(&mut stand, &shelf, &request)?;
                let end = length.min(offset.saturating_add(usize::try_from(asked).unwrap_or(usize::MAX)));
                let data = content.get(offset..end).unwrap_or_default();
                stand.check_object(
                    &["OP-005", "OP-007", "OS-008", "OS-010", "OS-011", "OS-012", "OS-013", "OS-021", "OS-023"],
                    "3.2, 4",
                    &format!("{asked} bytes from {offset} on of an object of {length} are {} bytes", data.len()),
                    &told(&answers),
                    answers == [Message::response(request.exchange, &range_body(as_length(length), data))],
                )?;
            }
        }
    }
    stand.finish()
}

/// An offset above the length of the object gets `range_not_satisfiable`, however far above it is and however
/// many bytes are asked for.
///
/// Requirement: OS-009
/// Requirement: OS-011
/// Requirement: OS-012
/// Requirement: OL-009
/// Requirement: OL-013
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_offset_above_the_length_is_not_satisfiable() -> Result<(), Failure> {
    let test = test_name!("an_offset_above_the_length_is_not_satisfiable");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let mut number = 0;
    for content in [content_of(LENGTH), Vec::new()] {
        let shelf = Shelf::of(&[&content])?;
        let object = object_hash(&content)?;
        let length = as_length(content.len());
        for offset in [length.saturating_add(1), u64::from(u32::MAX) + 1, u64::MAX - u64::from(u32::MAX), u64::MAX] {
            for asked in [1, u32::MAX] {
                number += 1;
                let request = request_of(&mut stand, number, 1, &Asked::read_of(&object, offset, asked).write())?;
                let answers = read_from(&mut stand, &shelf, &request)?;
                stand.check_object(
                    &["OS-009", "OS-011", "OS-012", "OL-009", "OL-013"],
                    "3.2, 4",
                    &format!("{asked} bytes from {offset} on of an object of {length} get range_not_satisfiable"),
                    &told(&answers),
                    code_of(&answers) == Some(RANGE_NOT_SATISFIABLE),
                )?;
            }
        }
    }
    stand.finish()
}

/// The answer to a read of an object that the source does not hold is, byte for byte, that of one that it does
/// not give, without a diagnostic even where the device sends the others; the log has both.
///
/// Requirement: OP-010
/// Requirement: OS-006
/// Requirement: OS-020
/// Requirement: OL-008
/// Requirement: OL-012
/// Requirement: OL-044
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_object_not_held_looks_as_one_not_given() -> Result<(), Failure> {
    let test = test_name!("an_object_not_held_looks_as_one_not_given");
    for mode in [cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG, cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE] {
        let mut setup = with_objects();
        setup.diagnostics = Some(mode);
        let mut stand = Stand::plain_asker(test, SEED, setup)?;
        let (held, other) = (content_of(LENGTH), content_of(LENGTH - 1));
        let (object, absent) = (object_hash(&held)?, object_hash(&other)?);
        let shelf = Shelf(vec![Held { object: object.clone(), content: held, given: false }]);
        for (number, name) in (1..).zip([&object, &absent]) {
            for (place, offset) in [0, 1, u64::MAX].into_iter().enumerate() {
                let number = number + 2 * u32::try_from(place).unwrap_or_default();
                let request = request_of(&mut stand, number, 1, &Asked::read_of(name, offset, 1).write())?;
                stand.logs(ANSWERER)?;
                let answers = read_from(&mut stand, &shelf, &request)?;
                let logs = stand.logs(ANSWERER)?;
                let expected = Message::error(request.exchange, OBJECT_NOT_AVAILABLE);
                stand.check_object(
                    &["OP-010", "OS-006", "OL-008", "OL-012", "OL-044"],
                    "3.4, 4",
                    &format!("with {mode:?} the error object_not_available with an empty diagnostic"),
                    &told(&answers),
                    answers == [expected],
                )?;
                stand.check_object(
                    &["OS-020"],
                    "4",
                    "the log of the source tells of the error it sent",
                    &format!("{logs:?}"),
                    logs.iter()
                        .any(|log| log.error_code == OBJECT_NOT_AVAILABLE && log.exchange == Some(request.exchange)),
                )?;
            }
        }
        stand.finish()?;
    }
    Ok(())
}

/// Every cut of each request, a read of no bytes, and an offer whose name is not UTF-8 or whose type is not ASCII, get `malformed_request`, whatever the source would say of the
/// object, and the application is not asked.
///
/// Requirement: OS-002
/// Requirement: OS-019
/// Requirement: OL-010
/// Requirement: OS-060
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_cut_short_is_malformed() -> Result<(), Failure> {
    let test = test_name!("a_request_cut_short_is_malformed");
    let object = object_hash(&content_of(LENGTH))?;
    let (name, media_type) = (b"hello.txt".to_vec(), b"text/plain".to_vec());
    let whole = [
        Asked::Offer { object: object.clone(), object_length: as_length(LENGTH), name, media_type },
        Asked::read_of(&object, 0, 1),
        Asked::Ended { object: object.clone(), result: ending::STORED },
    ];
    let mut bodies: Vec<Vec<u8>> = vec![Vec::new()];
    for body in whole.iter().map(Asked::write) {
        bodies.extend((1..body.len()).filter_map(|end| body.get(..end).map(<[u8]>::to_vec)));
    }
    bodies.extend([0, u64::MAX].map(|offset| Asked::read_of(&object, offset, 0).write()));
    let texts: [(&[u8], &[u8]); 5] = [
        (b"\xFF", b""),
        (b"lamp\xC3", b""),
        (b"\xC0\x80", b""),
        (b"\xED\xA0\x80", b""),
        (b"lamp", "\u{e9}".as_bytes()),
    ];
    bodies.extend(texts.map(|(name, media_type)| {
        let (name, media_type) = (name.to_vec(), media_type.to_vec());
        Asked::Offer { object: object.clone(), object_length: 1, name, media_type }.write()
    }));
    let mut number = 0;
    for bodies in bodies.chunks(40) {
        let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
        for body in bodies {
            number += 1;
            let request = request_of(&mut stand, number, 1, body)?;
            let answers = stand.asks(OBJECT_TRANSFER, &request)?;
            let given = stand.events(ANSWERER)?;
            stand.check_object(
                &["OS-002", "OS-019", "OL-010"],
                "3, 4",
                &format!("the body {} gets malformed_request and no event", hex(body)),
                &format!("{given:?}; {}", told(&answers)),
                given.is_empty() && answers == [Message::error(request.exchange, code::MALFORMED_REQUEST)],
            )?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// A request for an operation that nobody assigned gets `not_supported`, whatever follows the operation, and the log
/// says why.
///
/// Requirement: OS-002
/// Requirement: OL-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_unknown_operation_is_not_supported() -> Result<(), Failure> {
    let test = test_name!("an_unknown_operation_is_not_supported");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let fields = Asked::read_of(&object_hash(b"")?, 0, 1).write();
    let mut number = 0;
    for operation in operation::NOT_ASSIGNED {
        for rest in [&[], fields.get(1..).unwrap_or_default()] {
            number += 1;
            let request = request_of(&mut stand, number, 1, &[&[operation], rest].concat())?;
            stand.logs(ANSWERER)?;
            let answers = stand.asks(OBJECT_TRANSFER, &request)?;
            let (given, logs) = (stand.events(ANSWERER)?, stand.logs(ANSWERER)?);
            stand.check_object(
                &["OS-002", "OL-032"],
                "3, 8",
                &format!("the operation {operation:#04x} with {} bytes after it gets not_supported", rest.len()),
                &format!("{given:?}; {}; {logs:?}", told(&answers)),
                given.is_empty()
                    && code_of(&answers) == Some(code::NOT_SUPPORTED)
                    && logs.iter().any(|log| {
                        log.cause == cpb_protocols_log_cause::CPB_PROTOCOLS_LOG_OPERATION_NOT_SUPPORTED
                            && log.error_code == code::NOT_SUPPORTED
                    }),
            )?;
        }
    }
    stand.finish()
}

/// Bytes that a later version added after the fields of a request are skipped.
///
/// Requirement: OP-002
/// Requirement: OL-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fields_added_to_a_request_are_skipped() -> Result<(), Failure> {
    const ADDED: &[u8] = &[0, 1, 2];
    let test = test_name!("fields_added_to_a_request_are_skipped");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let content = content_of(10);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let (name, media_type) = (b"n".to_vec(), Vec::new());
    let requests = [
        (Asked::Offer { object: object.clone(), object_length: 10, name, media_type }, vec![answer::NOTED]),
        (Asked::read_of(&object, 4, 3), range_body(10, content.get(4..7).unwrap_or_default())),
        (Asked::Ended { object, result: ending::ABANDONED }, Vec::new()),
    ];
    for (number, (asked, response)) in (1..).zip(requests) {
        let request = request_of(&mut stand, number, 1, &[&asked.write(), ADDED].concat())?;
        let answers = read_from(&mut stand, &shelf, &request)?;
        stand.check_object(
            &["OP-002", "OL-033"],
            "3, 8",
            &format!("{asked:?} with {} bytes more is answered as without them", ADDED.len()),
            &told(&answers),
            answers == [Message::response(request.exchange, &response)],
        )?;
    }
    stand.finish()
}

/// The data of a response fit in the `max_response_length` of its request, and in what the source itself sends;
/// a greater number of packets than any memory has does no harm.
///
/// Requirement: OP-006
/// Requirement: OS-021
/// Requirement: OS-022
/// Requirement: OL-014
/// Requirement: OL-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_is_no_longer_than_its_request_takes() -> Result<(), Failure> {
    let test = test_name!("a_response_is_no_longer_than_its_request_takes");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let content = content_of(range_of_packets(6));
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    for (number, packets) in (1..).zip([1, 2, LONGEST_RESPONSE, LONGEST_RESPONSE + 1, u32::MAX]) {
        let request = request_of(&mut stand, number, packets, &Asked::read_of(&object, 0, u32::MAX).write())?;
        let answers = read_from(&mut stand, &shelf, &request)?;
        let most = range_of_packets(usize::try_from(packets.min(LONGEST_RESPONSE)).unwrap_or(1));
        let data = content.get(..most).unwrap_or_default();
        stand.check_object(
            &["OP-006", "OS-021", "OS-022", "OL-014", "OL-031"],
            "3.2, 4, 7.3",
            &format!("{packets} data packets for the response bring the first {most} bytes"),
            &told(&answers).chars().take(80).collect::<String>(),
            answers == [Message::response(request.exchange, &range_body(as_length(content.len()), data))],
        )?;
    }
    stand.finish()
}

/// A source with less room sends fewer bytes than were asked for, but not none where the object has some, and
/// none beyond the length it states: such data are refused, and the request still waits for its answer.
///
/// Requirement: OP-006
/// Requirement: OP-007
/// Requirement: OS-022
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_source_sends_what_the_object_has() -> Result<(), Failure> {
    let test = test_name!("a_source_sends_what_the_object_has");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let content = content_of(100);
    let object = object_hash(&content)?;
    let request = request_of(&mut stand, 1, 1, &Asked::read_of(&object, 90, 50).write())?;
    let mut answers = stand.asks(OBJECT_TRANSFER, &request)?;
    let events = stand.requests(ANSWERER)?;
    let [event] = events.as_slice() else {
        return Err(Failure::from(format!("one request expected, not {events:?}")));
    };
    let (name, _) = stand.asked_object(ANSWERER, event)?;
    for (length, what) in [(0, "no data before the end"), (11, "data beyond the end")] {
        let (status, _, _) = stand.send_range(ANSWERER, name, 100, &content_of(length))?;
        stand.settle()?;
        answers.extend(stand.plain_messages(ASKER)?);
        stand.check_object(
            &["OP-007"],
            "3.2",
            &format!("{what} are refused, and nothing is sent"),
            &format!("{status:?}; {}", told(&answers)),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT && answers.is_empty(),
        )?;
    }
    let (status, sent, taken) = stand.send_range(ANSWERER, name, 100, content.get(90..93).unwrap_or_default())?;
    stand.settle()?;
    answers.extend(stand.plain_messages(ASKER)?);
    stand.check_object(
        &["OP-006", "OS-022"],
        "3.2, 4",
        "three bytes of the ten there are",
        &format!("{status:?}, {sent}, {taken}; {}", told(&answers)),
        (status, sent, taken) == (OK, 3, true)
            && answers
                == [Message::response(request.exchange, &range_body(100, content.get(90..93).unwrap_or_default()))],
    )?;
    let (status, _, _) = stand.send_range(ANSWERER, name, 100, content.get(90..93).unwrap_or_default())?;
    stand.check_object(
        &[],
        "3.2",
        "a request that was answered is held no more",
        &format!("{status:?}"),
        status == Status::CPB_PROTOCOLS_STATUS_NOT_HELD,
    )?;
    stand.finish()
}

/// A device without a place for another request answers `busy` without a look at the body, as the form says; a request
/// that has a place is checked before the application can say that it has no room.
///
/// Requirement: OS-019
/// Requirement: OL-010
/// Requirement: OL-011
/// Requirement: OL-029
/// Requirement: OL-030
/// Requirement: OS-064
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_body_is_looked_at_once_there_is_a_place() -> Result<(), Failure> {
    const PLACES: u32 = 2;
    let test = test_name!("a_body_is_looked_at_once_there_is_a_place");
    let mut setup = with_objects();
    setup.limits.max_incoming_messages = PLACES;
    setup.limits.max_messages_per_sender = PLACES;
    setup.limits.max_outgoing_messages = PLACES;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let object = object_hash(&content_of(LENGTH))?;
    let good = Asked::read_of(&object, 0, 1).write();
    let malformed = Asked::read_of(&object, 0, 0).write();
    let mut waiting = Vec::new();
    let offer = Asked::Offer { object, object_length: 1, name: Vec::new(), media_type: Vec::new() }.write();
    for (number, body) in (1..).zip([&good, &offer]) {
        let request = request_of(&mut stand, number, 1, body)?;
        let answers = stand.asks(OBJECT_TRANSFER, &request)?;
        let given = stand.requests(ANSWERER)?;
        stand.check_object(
            &["OL-029", "OL-030"],
            "7.3",
            "a read and an offer that have a place are given to the application",
            &format!("{} events; {}", given.len(), told(&answers)),
            given.len() == 1 && answers.is_empty(),
        )?;
        waiting.extend(given);
    }
    for (number, body) in (PLACES + 1..).zip([&good, &malformed]) {
        let request = request_of(&mut stand, number, 1, body)?;
        let answers = stand.asks(OBJECT_TRANSFER, &request)?;
        let given = stand.events(ANSWERER)?;
        stand.check_object(
            &["OL-011", "OL-030"],
            "4, 7.3; application-protocols.md 3.6",
            "without a place the answer is busy, or none, whatever the body is",
            &format!("{given:?}; {}", told(&answers)),
            given.is_empty() && (answers.is_empty() || code_of(&answers) == Some(code::BUSY)),
        )?;
    }
    for event in &waiting {
        let status = stand.refuse(ANSWERER, event, code::BUSY, None)?;
        stand.settle()?;
        let answers = stand.plain_messages(ASKER)?;
        stand.check_object(
            &["OL-011", "OL-029", "OL-030"],
            "4, 7.3",
            "an application that has no room answers busy",
            &format!("{status:?}; {}", told(&answers)),
            status == OK && answers == [Message::error(event.exchange, code::BUSY)],
        )?;
    }
    let request = request_of(&mut stand, PLACES + 3, 1, &malformed)?;
    let answers = stand.asks(OBJECT_TRANSFER, &request)?;
    let given = stand.events(ANSWERER)?;
    stand.check_object(
        &["OS-019", "OL-010"],
        "4",
        "a malformed read that has a place gets malformed_request, and no application is asked for room",
        &format!("{given:?}; {}", told(&answers)),
        given.is_empty() && answers == [Message::error(request.exchange, code::MALFORMED_REQUEST)],
    )?;
    stand.finish()
}

/// A request of two data packets gets `request_too_long`: every request of the protocol has one.
///
/// Requirement: OS-059
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_of_two_packets_is_too_long() -> Result<(), Failure> {
    let test = test_name!("a_request_of_two_packets_is_too_long");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let read = Asked::read_of(&object_hash(b"")?, 0, 1).write();
    let long = [read, vec![0; ONE_PACKET]].concat();
    let request = request_of(&mut stand, 1, 1, &long)?;
    let answers = stand.asks(OBJECT_TRANSFER, &request)?;
    stand.check_object(
        &["OS-059"],
        "7.3",
        "a request longer than one data packet gets request_too_long",
        &told(&answers),
        answers == [Message::error(request.exchange, code::REQUEST_TOO_LONG)],
    )?;
    stand.finish()
}

/// Every result gets an empty response, also for an object that nobody offered; one that nobody assigned is read as
/// abandoned.
///
/// Requirement: OS-015
/// Requirement: OS-016
/// Requirement: OS-017
/// Requirement: OL-005
/// Requirement: OL-006
/// Requirement: OL-007
/// Requirement: OL-027
/// Requirement: OL-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_result_gets_an_empty_response() -> Result<(), Failure> {
    let test = test_name!("a_result_gets_an_empty_response");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let object = object_hash(&content_of(LENGTH))?;
    let assigned = [
        (ending::STORED, Ending::CPB_OBJECT_RESULT_STORED),
        (ending::MISMATCH, Ending::CPB_OBJECT_RESULT_MISMATCH),
        (ending::ABANDONED, Ending::CPB_OBJECT_RESULT_ABANDONED),
    ];
    let others = ending::NOT_ASSIGNED.map(|value| (value, Ending::CPB_OBJECT_RESULT_ABANDONED));
    for (number, (value, expected)) in (1..).zip(assigned.into_iter().chain(others)) {
        let body = Asked::Ended { object: object.clone(), result: value }.write();
        let request = request_of(&mut stand, number, 1, &body)?;
        let mut answers = stand.asks(OBJECT_TRANSFER, &request)?;
        let events = stand.requests(ANSWERER)?;
        let [event] = events.as_slice() else {
            return Err(Failure::from(format!("one result expected, not {events:?}; {}", told(&answers))));
        };
        let (name, asked) = stand.asked_object(ANSWERER, event)?;
        let (status, named, result) = stand.take_result(ANSWERER, name)?;
        stand.settle()?;
        answers.extend(stand.plain_messages(ASKER)?);
        stand.check_object(
            &["OS-015", "OS-016", "OS-017", "OL-005", "OL-006", "OL-007", "OL-027", "OL-035"],
            "3.3",
            &format!("the result {value:#04x} is read as {expected:?} and gets an empty response of 9 bytes"),
            &format!("{status:?}, {result:?}, {asked:?}; {}", told(&answers)),
            status == OK
                && named == object
                && result == expected
                && asked.operation == cpb_object_operation::CPB_OBJECT_OPERATION_RESULT
                && asked.result == expected
                && answers == [Message::response(request.exchange, &[])]
                && answers.iter().all(|answer| answer.write().len() == RESPONSE_HEADER),
        )?;
    }
    stand.finish()
}

/// Each call answers its own operation alone, and a request once.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_is_answered_by_its_own_call() -> Result<(), Failure> {
    let test = test_name!("a_request_is_answered_by_its_own_call");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let object = object_hash(b"")?;
    let offer = Asked::Offer { object: object.clone(), object_length: 0, name: Vec::new(), media_type: Vec::new() };
    let bodies = [offer, Asked::read_of(&object, 0, 1), Asked::Ended { object, result: ending::STORED }];
    for (place, body) in bodies.iter().enumerate() {
        let number = u32::try_from(place).unwrap_or_default() + 1;
        let request = request_of(&mut stand, number, 1, &body.write())?;
        let mut answers = stand.asks(OBJECT_TRANSFER, &request)?;
        let events = stand.requests(ANSWERER)?;
        let [event] = events.as_slice() else {
            return Err(Failure::from(format!("one request expected, not {events:?}")));
        };
        let (name, _) = stand.asked_object(ANSWERER, event)?;
        // The calls of the other operations first, then that of its own, twice.
        for call in [(place + 1) % 3, (place + 2) % 3, place, place] {
            let status = match call {
                0 => stand.answer_offer(ANSWERER, name, Answer::CPB_OBJECT_OFFER_DECLINED)?,
                1 => stand.send_range(ANSWERER, name, 0, &[])?.0,
                _ => stand.take_result(ANSWERER, name)?.0,
            };
            stand.settle()?;
            let before = answers.len();
            answers.extend(stand.plain_messages(ASKER)?);
            let answered = call == place && before == 0;
            let expected = if answered { OK } else { Status::CPB_PROTOCOLS_STATUS_NOT_HELD };
            stand.check_object(
                &[],
                "3",
                &format!("the call {call} for the request {place} gives {expected:?}"),
                &format!("{status:?}; {}", told(&answers)),
                status == expected && answers.len() == before + usize::from(answered),
            )?;
        }
        let (status, _) = stand.object_request(ANSWERER, name)?;
        let held = status != Status::CPB_PROTOCOLS_STATUS_NOT_HELD;
        stand.check_object(&[], "3", "an answered request is held no more", &format!("{status:?}"), !held)?;
    }
    stand.finish()
}

/// A device that takes no requests of the protocol sends nothing in answer to them, and a notification of the
/// protocol brings no event and no answer.
///
/// Requirement: OS-018
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn notifications_and_unwanted_requests_get_no_answer() -> Result<(), Failure> {
    let test = test_name!("notifications_and_unwanted_requests_get_no_answer");
    let read = Asked::read_of(&object_hash(b"")?, 0, 1).write();
    for answers_requests in [true, false] {
        let mut setup = with_objects();
        setup.objects = Some(ObjectSetup { answers: answers_requests, longest_response: LONGEST_RESPONSE });
        let mut stand = Stand::plain_asker(test, SEED, setup)?;
        let exchange = ExchangeId::new(stand.state(ASKER)?.boot_count, 1);
        let mut messages = vec![Message::Notification { exchange, body: read.clone() }];
        if !answers_requests {
            messages.push(Message::Request(request_of(&mut stand, 2, 1, &read)?));
        }
        for message in messages {
            stand.plain_message(ASKER, ANSWERER, OBJECT_TRANSFER, &message)?;
            let (given, answers) = (stand.events(ANSWERER)?, stand.plain_messages(ASKER)?);
            stand.check_object(
                &["OS-018"],
                "3.4; application-protocols.md 3.6, 3.8",
                "no event and no answer",
                &format!("{given:?}; {}", told(&answers)),
                given.is_empty() && answers.is_empty(),
            )?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// An offer has the fields of the object in one data packet of the size the document gives; a name or a type
/// that its length cannot say is not sent, and a source that states neither sends them empty.
///
/// Requirement: OP-002
/// Requirement: OP-003
/// Requirement: OS-003
/// Requirement: OS-057
/// Requirement: OL-022
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_offer_has_the_fields_of_the_object() -> Result<(), Failure> {
    let test = test_name!("an_offer_has_the_fields_of_the_object");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let object = object_hash(&content_of(LENGTH))?;
    let (longest, too_long) = ("n".repeat(MAX_TEXT_LENGTH), "n".repeat(MAX_TEXT_LENGTH + 1));
    let offers = [
        (None, None, 0),
        (Some("hello.txt"), Some("text/plain"), 21),
        (Some(""), Some(""), u64::MAX),
        (Some("\u{43b}\u{430}\u{43c}\u{43f}\u{430}"), None, 1),
        (Some(longest.as_str()), Some(longest.as_str()), 1),
    ];
    for (name, media_type, object_length) in offers {
        let offer = Offer { object: &object, object_length, name, media_type };
        let (status, _) = stand.offer(ASKER, ANSWERER, &offer)?;
        stand.sent("cpb_protocols_send_object_offer", status)?;
        stand.settle()?;
        let taken = stand.plain_messages(ANSWERER)?;
        let bytes = |text: Option<&str>| text.unwrap_or_default().as_bytes().to_vec();
        let (name, media_type) = (bytes(name), bytes(media_type));
        let size = REQUEST_HEADER + 1 + hash_length()? + 8 + 2 + name.len() + media_type.len();
        let expected = Asked::Offer { object: object.clone(), object_length, name, media_type }.write();
        stand.check_object(
            &["OP-002", "OP-003", "OS-003", "OS-057", "OL-022"],
            "3.1, 7.2",
            &format!("an offer of {size} bytes that takes a response of one data packet"),
            &told(&taken),
            matches!(taken.as_slice(), [Message::Request(request)] if request.body == expected
                && request.max_response_length == 1)
                && taken.iter().all(|message| message.write().len() == size),
        )?;
    }
    for (name, media_type) in [(Some(too_long.as_str()), None), (None, Some(too_long.as_str()))] {
        let offer = Offer { object: &object, object_length: 1, name, media_type };
        let (status, _) = stand.offer(ASKER, ANSWERER, &offer)?;
        stand.check_object(
            &["OL-022"],
            "3.1, 7.1",
            "a text of 256 bytes is refused",
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_TOO_LONG,
        )?;
    }
    stand.finish()
}

/// A source reads each answer to its offer, takes one it does not know for `noted`, skips bytes added after the
/// answer, and does not understand a response without one.
///
/// Requirement: OP-002
/// Requirement: OS-005
/// Requirement: OL-001
/// Requirement: OL-002
/// Requirement: OL-003
/// Requirement: OL-004
/// Requirement: OL-033
/// Requirement: OL-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_source_reads_the_answer_to_its_offer() -> Result<(), Failure> {
    let test = test_name!("a_source_reads_the_answer_to_its_offer");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let object = object_hash(b"")?;
    let assigned = [
        (answer::NOTED, Answer::CPB_OBJECT_OFFER_NOTED),
        (answer::STORED_ALREADY, Answer::CPB_OBJECT_OFFER_STORED_ALREADY),
        (answer::DECLINED, Answer::CPB_OBJECT_OFFER_DECLINED),
        (answer::TOO_LONG, Answer::CPB_OBJECT_OFFER_TOO_LONG),
    ];
    let others = answer::NOT_ASSIGNED.map(|value| (value, Answer::CPB_OBJECT_OFFER_NOTED));
    for (value, expected) in assigned.into_iter().chain(others) {
        for body in [vec![value], vec![value, 0, 1]] {
            let offer = Offer { object: &object, object_length: 0, name: None, media_type: None };
            let (status, exchange) = stand.offer(ASKER, ANSWERER, &offer)?;
            stand.sent("cpb_protocols_send_object_offer", status)?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, &body))?;
            let ended = stand.outcome(ASKER, exchange)?;
            let response = ended.as_ref().map(|ended| ended.response.clone()).unwrap_or_default();
            let (status, read) = read_offer_answer(&response);
            stand.check_object(
                &["OP-002", "OS-005", "OL-001", "OL-002", "OL-003", "OL-004", "OL-033", "OL-035"],
                "3, 3.1",
                &format!("the answer {value:#04x} in {} bytes is read as {expected:?}", body.len()),
                &format!("{}, {status:?}, {read:?}", told_outcome(ended.as_ref())),
                ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE) && status == OK && read == expected,
            )?;
        }
    }
    let offer = Offer { object: &object, object_length: 0, name: None, media_type: None };
    let (_, exchange) = stand.offer(ASKER, ANSWERER, &offer)?;
    stand.settle()?;
    stand.plain_messages(ANSWERER)?;
    stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, &[]))?;
    let ended = stand.outcome(ASKER, exchange)?;
    let (status, _) = read_offer_answer(&[]);
    stand.check_object(
        &["OL-033"],
        "3.1",
        "a response without an answer is not understood",
        &format!("{}, {status:?}", told_outcome(ended.as_ref())),
        ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD) && status != OK,
    )?;
    stand.finish()
}

/// The source goes on answering reads after a new session and after a restart, and once the content has changed or is
/// gone its application answers `object_not_available`.
///
/// Requirement: OL-042
/// Requirement: OL-043
/// Requirement: OL-044
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_source_goes_on_while_it_has_the_object() -> Result<(), Failure> {
    let test = test_name!("a_source_goes_on_while_it_has_the_object");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let content = content_of(50);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let empty = Shelf(Vec::new());
    for number in 1..=4 {
        match number {
            2 => stand.new_session(ANSWERER)?,
            3 => stand.restart(ANSWERER)?,
            _ => {}
        }
        let body = Asked::read_of(&object, 0, 100).write();
        let request = request_of(&mut stand, number, 1, &body)?;
        let held = number < 4;
        let answers = read_from(&mut stand, if held { &shelf } else { &empty }, &request)?;
        let expected = if held {
            Message::response(request.exchange, &range_body(50, &content))
        } else {
            Message::error(request.exchange, OBJECT_NOT_AVAILABLE)
        };
        stand.check_object(
            &["OL-042", "OL-043", "OL-044"],
            "4, B",
            if held { "the bytes of the object" } else { "object_not_available for an object that is gone" },
            &told(&answers),
            answers == [expected],
        )?;
    }
    stand.finish()
}
