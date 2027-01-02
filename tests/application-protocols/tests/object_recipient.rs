// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The recipient of an object (object-transfer.md 3.1, 3.3, 5): how the library answers offers, asks for ranges,
//! checks the whole and sends the result, with a source that has the library and with one of another maker.

use cpb_application_protocols_sys::{
    cpb_exchange_outcome, cpb_object_offer_answer, cpb_object_operation, cpb_object_result, cpb_protocols_status,
};
use cpb_application_protocols_tests::messages::{Message, code};
use cpb_application_protocols_tests::object_calls::{
    Hasher, Offer, Reading, Step, hash_length, hash_of_parts, object_hash, range_length,
};
use cpb_application_protocols_tests::object_scenes::{
    Shelf, StepKind, content_of, ends_whole, honest_range, put_together, told_steps, with_objects,
};
use cpb_application_protocols_tests::objects::{
    Asked, OBJECT_NOT_AVAILABLE, OBJECT_TRANSFER, RANGE_NOT_SATISFIABLE, answer, ending, packets_of_range, range_body,
    range_of_packets,
};
use cpb_application_protocols_tests::protocols::{Detail, ObjectSetup, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, THIRD, ended_with, told, told_outcome};
use cpb_application_protocols_tests::stand::{LONGEST_RESPONSE, OK, Stand, suite_of_the_run};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_sys::cpb_cipher_suite;

/// The seed of every run in this file.
const SEED: u64 = 0x5245_4349;
/// The length of the object of most tests: more than two data packets and less than three.
const LENGTH: usize = 2500;
/// The same as the protocol carries it.
const LENGTH_SENT: u64 = 2500;
/// The bytes of a range that fills one data packet, and of one that fills as many as the device takes.
const ONE_PACKET: u32 = 1007;
const LONGEST_RANGE: u32 = 4079;
/// The lengths of a request and a response without bodies.
const REQUEST_HEADER: usize = 17;
/// The places of an asker with the library and of the source it asks.
const FROM_ANSWERER: (usize, usize) = (ASKER, ANSWERER);

type Status = cpb_protocols_status;
type Outcome = cpb_exchange_outcome;
type Ending = cpb_object_result;

/// Two members with the library and Object Transfer.
fn two(test: &str) -> Result<Stand, Failure> {
    Stand::new(test, SEED, vec![Some(with_objects()), Some(with_objects())])
}

/// A reading that the library begins.
fn begin(stand: &Stand, object: &[u8], greatest: u64, length: Option<u64>) -> Result<Reading, Failure> {
    let reading = stand.begin_reading(ASKER, object, greatest, length)?;
    reading.map_err(|status| Failure::from(format!("cpb_object_reading_init returned {status:?}")))
}

/// Checks that the steps bring `content` from `offset` on, and that the last of them has the whole.
fn is_whole(stand: &Stand, rows: &[&str], steps: &[Step], content: &[u8], offset: usize) -> Result<(), Failure> {
    let rest = content.get(offset..).unwrap_or_default();
    let begin = u64::try_from(offset).unwrap_or(u64::MAX);
    stand.check_object(
        rows,
        "5.2, 5.3",
        &format!("the bytes from {offset} on of an object of {}, and then that it is whole", content.len()),
        &told_steps(steps),
        ends_whole(steps, begin) && put_together(steps) == rest,
    )
}

/// A step that brings no bytes: nothing of the content is given with it.
fn brings_nothing(step: Option<&Step>, kind: StepKind) -> bool {
    step.is_some_and(|step| step.kind == kind && step.data.is_empty())
}

/// A step for a result line.
fn told_step(step: Option<&Step>) -> String {
    step.map_or_else(|| "no step".to_owned(), |step| told_steps(std::slice::from_ref(step)))
}

/// A recipient asks for each range with the fields of the document in a request of the size it gives, for a response of
/// the data packets that carry the range, and has the object after the last one, whatever its length.
///
/// Requirement: OP-002
/// Requirement: OP-018
/// Requirement: OS-007
/// Requirement: OS-010
/// Requirement: OS-013
/// Requirement: OS-026
/// Requirement: OS-034
/// Requirement: OS-036
/// Requirement: OS-057
/// Requirement: OL-024
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_reading_asks_for_one_range_after_another() -> Result<(), Failure> {
    let test = test_name!("a_reading_asks_for_one_range_after_another");
    let size = REQUEST_HEADER + 1 + hash_length()? + 8 + 4;
    for length in [0, 1, 1007, 1008, LENGTH] {
        let (content, sent) = (content_of(length), u64::try_from(length).unwrap_or(u64::MAX));
        let object = object_hash(&content)?;
        for (range, known) in [(700, None), (ONE_PACKET, Some(sent)), (ONE_PACKET + 1, None), (LONGEST_RANGE, None)] {
            let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
            let mut reading = begin(&stand, &object, sent, known)?;
            let mut steps: Vec<Step> = Vec::new();
            while steps.last().is_none_or(|step| step.kind == StepKind::CPB_OBJECT_READING_PART) {
                let arrived = u64::try_from(put_together(&steps).len()).unwrap_or(u64::MAX);
                let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, range)?;
                stand.settle()?;
                let taken = stand.plain_messages(ANSWERER)?;
                let expected = Asked::read_of(&object, arrived, range);
                stand.check_object(
                    &["OP-002", "OS-007", "OS-026", "OS-057", "OL-024"],
                    "3.2, 5.1, 7.2",
                    &format!("a request of {size} bytes for {range} bytes from {arrived} on"),
                    &told(&taken),
                    matches!(taken.as_slice(), [Message::Request(request)] if request.body == expected.write()
                        && request.max_response_length == packets_of_range(range))
                        && taken.iter().all(|message| message.write().len() == size),
                )?;
                stand.answers_plainly(OBJECT_TRANSFER, &honest_range(exchange, &expected, &content))?;
                steps.extend(stand.step_of(ASKER, &mut reading, exchange)?);
                let state = reading.state()?;
                let arrived = u64::try_from(put_together(&steps).len()).unwrap_or(u64::MAX);
                stand.check_object(
                    &["OP-018", "OS-013", "OS-034"],
                    "3.2, 5.3",
                    "the state has the length of the object after the first response and what has arrived",
                    &format!("{:?} of {:?}", state.offset, state.object_length),
                    state.object == object && state.object_length == Some(sent) && state.offset == arrived,
                )?;
            }
            is_whole(&stand, &["OS-010", "OS-036"], &steps, &content, 0)?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// A range that fills n data packets has n times 1024 bytes less 17, as the table says; a range of no bytes, or one of
/// more data packets than the device takes, is not asked for.
///
/// Requirement: OS-026
/// Requirement: OS-027
/// Requirement: OL-015
/// Requirement: OL-016
/// Requirement: OL-017
/// Requirement: OL-018
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_range_fills_its_data_packets() -> Result<(), Failure> {
    let test = test_name!("a_range_fills_its_data_packets");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    for (packets, length) in [(0, 0), (1, 1007), (2, 2031), (4, 4079), (16, 16_367), (64, 65_519)] {
        let given = range_length(packets);
        stand.check_object(
            &["OS-027", "OL-015", "OL-016", "OL-017", "OL-018"],
            "5.1",
            &format!("a range of {length} bytes fills {packets} data packets"),
            &given.to_string(),
            given == length && (packets == 0 || packets_of_range(given) == packets),
        )?;
    }
    for (packets, length) in [(4_194_304, 4_294_967_279), (4_194_305, u32::MAX), (u32::MAX, u32::MAX)] {
        let given = range_length(packets);
        stand.check_object(
            &["OS-027"],
            "3.2, 5.1",
            &format!("a range for {packets} data packets has {length} bytes: no length is above uint32"),
            &given.to_string(),
            given == length,
        )?;
    }
    let object = object_hash(&content_of(LENGTH))?;
    let mut reading = begin(&stand, &object, u64::MAX, None)?;
    for length in [0, LONGEST_RANGE + 1, u32::MAX] {
        let (status, _) = stand.ask_range(FROM_ANSWERER, &mut reading, length)?;
        stand.settle()?;
        let taken = stand.plain_messages(ANSWERER)?;
        stand.check_object(
            &["OS-026", "OS-059"],
            "3.2, 5.1, 7.3",
            &format!("a range of {length} bytes is refused, and nothing is sent"),
            &format!("{status:?}; {}", told(&taken)),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT && taken.is_empty(),
        )?;
    }
    stand.finish()
}

/// Ranges of 16 and of 64 data packets bring the bytes the table gives in one response each.
///
/// Requirement: OS-027
/// Requirement: OS-059
/// Requirement: OL-017
/// Requirement: OL-018
/// Requirement: OL-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_long_range_comes_in_one_response() -> Result<(), Failure> {
    const PACKETS: u32 = 64;
    let test = test_name!("a_long_range_comes_in_one_response");
    let setup = || {
        let mut setup =
            Setup { objects: Some(ObjectSetup { answers: true, longest_response: PACKETS }), ..with_objects() };
        setup.limits.longest_message_sent = PACKETS;
        setup.limits.longest_message_taken = PACKETS;
        setup.max_queued_packets = setup.max_queued_packets.max(2 * PACKETS);
        Some(setup)
    };
    let mut stand = Stand::new(test, SEED, vec![setup(), setup()])?;
    let content = content_of(16_367 + 65_519 + 1);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let mut reading = begin(&stand, &object, u64::MAX, None)?;
    let mut steps = Vec::new();
    for length in [16_367, 65_519, 1] {
        let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, length)?;
        stand.settle()?;
        stand.serve_objects(ANSWERER, &shelf)?;
        let step = stand.step_of(ASKER, &mut reading, exchange)?;
        stand.check_object(
            &["OS-027", "OS-059", "OL-017", "OL-018", "OL-031"],
            "5.1, 7.3",
            &format!("one response with {length} bytes"),
            &told_step(step.as_ref()),
            step.as_ref().is_some_and(|step| u32::try_from(step.data.len()) == Ok(length)),
        )?;
        steps.extend(step);
    }
    is_whole(&stand, &["OL-018"], &steps, &content, 0)?;
    stand.finish()
}

/// A source may send fewer bytes than were asked for; the recipient asks for the rest from there on.
///
/// Requirement: OP-006
/// Requirement: OS-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_shorter_range_is_followed_by_the_rest() -> Result<(), Failure> {
    let test = test_name!("a_shorter_range_is_followed_by_the_rest");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let content = content_of(20);
    let object = object_hash(&content)?;
    let mut reading = begin(&stand, &object, 20, None)?;
    let mut steps = Vec::new();
    for given in [1, 5, 1, 13] {
        let step = stand.is_given_range(&mut reading, 100, |exchange, asked| {
            let Asked::Read { object, offset, .. } = asked else {
                return Message::error(exchange, code::NOT_SUPPORTED);
            };
            honest_range(exchange, &Asked::read_of(object, *offset, given), &content)
        })?;
        steps.extend(step);
    }
    is_whole(&stand, &["OP-006", "OS-007"], &steps, &content, 0)?;
    stand.finish()
}

/// A response that is no answer to the range changes nothing: one without a length, one with more bytes than were asked
/// for, one that reaches beyond the length it states, one whose length is below the offset, and one without bytes before
/// the end of the object. Its length is not compared with an earlier one, and the same range can be asked for again.
///
/// Requirement: OP-007
/// Requirement: OP-017
/// Requirement: OS-014
/// Requirement: OL-034
/// Requirement: OS-061
/// Requirement: OS-062
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_range_that_does_not_fit_is_not_understood() -> Result<(), Failure> {
    const ASKED: u32 = 10;
    let test = test_name!("a_range_that_does_not_fit_is_not_understood");
    let content = content_of(30);
    let object = object_hash(&content)?;
    let bodies = [
        ("without a length", Vec::new()),
        ("with seven bytes", vec![0; 7]),
        ("with 11 bytes of the 10", range_body(30, &content_of(11))),
        ("with 1000 bytes of the 10", range_body(u64::MAX, &content_of(1000))),
        ("with 10 bytes of the 9 there are", range_body(19, &content_of(10))),
        ("with a length below the offset", range_body(9, &[])),
        ("with a length below the offset and a byte", range_body(9, &[1])),
        ("without bytes before the end", range_body(30, &[])),
        ("without bytes before the end of a longer object", range_body(31, &[])),
    ];
    for known in [None, Some(30)] {
        for (what, body) in &bodies {
            let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
            let mut reading = begin(&stand, &object, 30, known)?;
            let mut steps = Vec::new();
            let honest = |exchange, asked: &Asked| honest_range(exchange, asked, &content);
            steps.extend(stand.is_given_range(&mut reading, ASKED, honest)?);
            let before = reading.state()?;
            let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, ASKED)?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, body))?;
            let event = stand.events(ASKER)?.into_iter().find(|event| event.exchange == exchange);
            let event = event.ok_or("a read without an outcome")?;
            let (_, step) = reading.take(&event)?;
            let Detail::Ended(ended) = &event.detail else { return Err(Failure::from("no end of an exchange")) };
            let ended = Some(&**ended);
            stand.check_object(
                &["OP-007", "OP-017", "OS-014", "OL-034"],
                "3.2, 8",
                &format!("a response {what} is not understood, and the reading has what it had"),
                &format!("{}; {:?}", told_step(Some(&step)), event.detail),
                brings_nothing(Some(&step), StepKind::CPB_OBJECT_READING_NOT_UNDERSTOOD)
                    && reading.state()? == before
                    && ended_with(ended, Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD),
            )?;
            for _ in 0..2 {
                steps.extend(stand.is_given_range(&mut reading, ASKED, honest)?);
            }
            is_whole(&stand, &["OS-014"], &steps, &content, 0)?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// Checks that a reading has ended: it asks for nothing more and takes no stored bytes.
fn has_ended(stand: &mut Stand, rows: &[&str], reading: &mut Reading) -> Result<(), Failure> {
    let ended = Status::CPB_PROTOCOLS_STATUS_ALREADY_DECIDED;
    let (asked, _) = stand.ask_range(FROM_ANSWERER, reading, ONE_PACKET)?;
    let (stored, _) = reading.take_stored(b"a")?;
    stand.settle()?;
    let taken = stand.plain_messages(ANSWERER)?;
    stand.check_object(
        rows,
        "5.3",
        "the reading has ended and does not begin again by itself",
        &format!("{asked:?}, {stored:?}; {}", told(&taken)),
        asked == ended && stored == ended && taken.is_empty(),
    )
}

/// Content with another hash is a mismatch once it is whole, and until then no step says that it is the object.
///
/// Requirement: OP-017
/// Requirement: OP-019
/// Requirement: OS-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn false_content_is_a_mismatch_at_the_end() -> Result<(), Failure> {
    let test = test_name!("false_content_is_a_mismatch_at_the_end");
    let content = content_of(LENGTH);
    let object = object_hash(&content)?;
    for changed in [0, 1006, 1007, LENGTH - 1] {
        let mut false_content = content.clone();
        if let Some(byte) = false_content.get_mut(changed) {
            *byte ^= 1;
        }
        let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
        let mut reading = begin(&stand, &object, LENGTH_SENT, None)?;
        for range in [1, 2, 3] {
            let step = stand.is_given_range(&mut reading, ONE_PACKET, |exchange, asked| {
                honest_range(exchange, asked, &false_content)
            })?;
            let kind =
                if range < 3 { StepKind::CPB_OBJECT_READING_PART } else { StepKind::CPB_OBJECT_READING_MISMATCH };
            stand.check_object(
                &["OP-017", "OP-019", "OS-036"],
                "5.3",
                &format!("with byte {changed} changed, the range {range} brings {kind:?}"),
                &told_step(step.as_ref()),
                step.as_ref().is_some_and(|step| step.kind == kind && step.data.is_empty() == (range == 3)),
            )?;
        }
        has_ended(&mut stand, &["OP-019"], &mut reading)?;
        stand.finish()?;
    }
    Ok(())
}

/// Two lengths of one object that differ, of the offer and a response or of two responses, are a mismatch, whatever the
/// bytes are.
///
/// Requirement: OP-019
/// Requirement: OS-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn two_lengths_of_one_object_are_a_mismatch() -> Result<(), Failure> {
    let test = test_name!("two_lengths_of_one_object_are_a_mismatch");
    let content = content_of(30);
    let object = object_hash(&content)?;
    for (known, first) in [(Some(30), None), (None, Some(30)), (Some(30), Some(30))] {
        for other in [29_u64, 31, u64::MAX] {
            let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
            let mut reading = begin(&stand, &object, u64::MAX, known)?;
            if let Some(length) = first {
                let data = content.get(..10).unwrap_or_default();
                stand.is_given_range(&mut reading, 10, |exchange, _| {
                    Message::response(exchange, &range_body(length, data))
                })?;
            }
            let step = stand.is_given_range(&mut reading, 10, |exchange, asked| {
                let Asked::Read { offset, .. } = asked else { return Message::error(exchange, code::NOT_SUPPORTED) };
                let begin = usize::try_from(*offset).unwrap_or_default();
                Message::response(exchange, &range_body(other, content.get(begin..begin + 10).unwrap_or_default()))
            })?;
            stand.check_object(
                &["OP-019", "OS-035"],
                "5.3",
                &format!("the lengths 30 and {other} of one object are a mismatch"),
                &told_step(step.as_ref()),
                brings_nothing(step.as_ref(), StepKind::CPB_OBJECT_READING_MISMATCH),
            )?;
            has_ended(&mut stand, &["OP-019", "OS-035"], &mut reading)?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// The length is compared with the greatest the recipient takes before any content: of an offer when the reading
/// begins, and otherwise with the first response, whose bytes are not given.
///
/// Requirement: OP-016
/// Requirement: OS-034
/// Requirement: OL-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_length_above_the_greatest_ends_the_reading() -> Result<(), Failure> {
    let test = test_name!("a_length_above_the_greatest_ends_the_reading");
    let content = content_of(30);
    let object = object_hash(&content)?;
    for (greatest, length) in [(29, 30), (0, 1), (30, u64::MAX), (u64::MAX - 1, u64::MAX)] {
        let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
        let refused = stand.begin_reading(ASKER, &object, greatest, Some(length))?;
        stand.check_object(
            &["OP-016", "OL-028"],
            "5.3, 7.3",
            &format!("an offered length of {length} above {greatest} begins no reading"),
            &format!("{refused:?}"),
            matches!(refused, Err(Status::CPB_PROTOCOLS_STATUS_TOO_LONG)),
        )?;
        let mut reading = begin(&stand, &object, greatest, None)?;
        let step = stand.is_given_range(&mut reading, 30, |exchange, _| {
            let data = content.get(..30.min(usize::try_from(length).unwrap_or(usize::MAX))).unwrap_or_default();
            Message::response(exchange, &range_body(length, data))
        })?;
        stand.check_object(
            &["OP-016", "OS-034", "OL-028"],
            "5.3, 7.3",
            &format!("after the first response with {length} the reading ends without bytes"),
            &told_step(step.as_ref()),
            brings_nothing(step.as_ref(), StepKind::CPB_OBJECT_READING_TOO_LONG)
                && step.as_ref().is_some_and(|step| step.object_length == length),
        )?;
        has_ended(&mut stand, &["OP-016"], &mut reading)?;
        stand.finish()?;
    }
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let mut reading = begin(&stand, &object, 30, None)?;
    let step = stand.is_given_range(&mut reading, 30, |exchange, asked| honest_range(exchange, asked, &content))?;
    is_whole(&stand, &["OP-016", "OL-028"], &step.into_iter().collect::<Vec<_>>(), &content, 0)?;
    stand.finish()
}

/// An error leaves the reading where it was, with the code for the application, and another source can go on.
///
/// Requirement: OP-013
/// Requirement: OP-015
/// Requirement: OL-008
/// Requirement: OL-009
/// Requirement: OL-044
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_refused_range_can_come_from_another_source() -> Result<(), Failure> {
    let test = test_name!("a_refused_range_can_come_from_another_source");
    let content = content_of(LENGTH);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let mut stand = Stand::new(test, SEED, vec![Some(with_objects()), None, Some(with_objects())])?;
    let mut reading = begin(&stand, &object, u64::MAX, None)?;
    let honest = |exchange, asked: &Asked| honest_range(exchange, asked, &content);
    let mut steps: Vec<Step> = stand.is_given_range(&mut reading, ONE_PACKET, honest)?.into_iter().collect();
    let before = reading.state()?;
    for error in [code::BUSY, OBJECT_NOT_AVAILABLE, RANGE_NOT_SATISFIABLE, code::NOT_SUPPORTED, 0x8003, u16::MAX] {
        let step = stand.is_given_range(&mut reading, ONE_PACKET, |exchange, _| Message::error(exchange, error))?;
        stand.check_object(
            &["OL-008", "OL-009", "OL-044"],
            "3.4, 5.1, B",
            &format!("the error {error:#06x} is told, and the reading has what it had"),
            &told_step(step.as_ref()),
            brings_nothing(step.as_ref(), StepKind::CPB_OBJECT_READING_REFUSED)
                && step.as_ref().is_some_and(|step| step.error_code == error)
                && reading.state()? == before,
        )?;
    }
    steps.extend(stand.reads_to_the_end((ASKER, THIRD), &mut reading, ONE_PACKET, &shelf)?);
    is_whole(&stand, &["OP-013", "OP-015"], &steps, &content, 0)?;
    stand.finish()
}

/// Only the range asked for last is taken: an answer to an earlier one changes nothing, in whatever order they come.
///
/// Requirement: OL-039
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_answer_to_an_earlier_range_is_ignored() -> Result<(), Failure> {
    let test = test_name!("an_answer_to_an_earlier_range_is_ignored");
    let content = content_of(30);
    let object = object_hash(&content)?;
    for earlier_first in [true, false] {
        let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
        let mut reading = begin(&stand, &object, 30, None)?;
        let earlier = stand.asks_range(FROM_ANSWERER, &mut reading, 10)?;
        let later = stand.asks_range(FROM_ANSWERER, &mut reading, 30)?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        let mut answers = [(earlier, 10), (later, 30)];
        if !earlier_first {
            answers.reverse();
        }
        for (exchange, length) in answers {
            let answer = honest_range(exchange, &Asked::read_of(&object, 0, length), &content);
            stand.answers_plainly(OBJECT_TRANSFER, &answer)?;
            let step = stand.step_of(ASKER, &mut reading, exchange)?;
            if exchange == later {
                is_whole(&stand, &["OL-039"], &step.into_iter().collect::<Vec<_>>(), &content, 0)?;
            } else {
                stand.check_object(
                    &["OL-039"],
                    "B",
                    "the answer to the earlier range brings nothing",
                    &told_step(step.as_ref()),
                    brings_nothing(step.as_ref(), StepKind::CPB_OBJECT_READING_OTHER_EXCHANGE),
                )?;
            }
        }
        stand.finish()?;
    }
    Ok(())
}

/// What comes between two ranges of a reading.
#[derive(Clone, Copy, Debug)]
enum Between {
    RecipientBegins,
    SourceBegins,
    GroupStateChanges,
    SourceRestarts,
}

/// A new session of either device, a new group state and a restart of the source end neither the object nor what the
/// recipient has of it: it asks for the rest with the same object hash.
///
/// Requirement: OS-030
/// Requirement: OS-031
/// Requirement: OS-032
/// Requirement: OL-040
/// Requirement: OL-042
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_reading_goes_on_after_an_interruption() -> Result<(), Failure> {
    use Between::{GroupStateChanges, RecipientBegins, SourceBegins, SourceRestarts};
    let test = test_name!("a_reading_goes_on_after_an_interruption");
    let content = content_of(LENGTH);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    for between in [RecipientBegins, SourceBegins, GroupStateChanges, SourceRestarts] {
        for while_asked in [false, true] {
            let mut stand = two(test)?;
            let mut reading = begin(&stand, &object, LENGTH_SENT, None)?;
            let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
            stand.settle()?;
            stand.serve_objects(ANSWERER, &shelf)?;
            let mut steps: Vec<Step> = stand.step_of(ASKER, &mut reading, exchange)?.into_iter().collect();
            if while_asked {
                stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
            }
            match between {
                RecipientBegins => stand.new_session(ASKER)?,
                SourceBegins => stand.new_session(ANSWERER)?,
                GroupStateChanges => stand.next_group_state(&[])?,
                SourceRestarts => stand.restart(ANSWERER)?,
            }
            steps.extend(stand.reads_to_the_end(FROM_ANSWERER, &mut reading, ONE_PACKET, &shelf)?);
            is_whole(&stand, &["OS-030", "OS-031", "OS-032", "OL-040", "OL-042"], &steps, &content, 0)?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// After a restart the recipient gives the reading what it had stored, in parts of any length, and asks for the rest; the
/// stored bytes are checked with the whole.
///
/// Requirement: OS-033
/// Requirement: OS-036
/// Requirement: OL-041
/// Requirement: OL-045
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_restarted_recipient_goes_on_with_what_it_has() -> Result<(), Failure> {
    let test = test_name!("a_restarted_recipient_goes_on_with_what_it_has");
    let content = content_of(LENGTH);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    for damaged in [false, true] {
        let mut stand = two(test)?;
        let mut reading = begin(&stand, &object, LENGTH_SENT, None)?;
        let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
        stand.settle()?;
        stand.serve_objects(ANSWERER, &shelf)?;
        let mut stored: Vec<u8> =
            stand.step_of(ASKER, &mut reading, exchange)?.map(|step| step.data).unwrap_or_default();
        stand.restart(ASKER)?;
        if let Some(byte) = stored.get_mut(500).filter(|_| damaged) {
            *byte ^= 1;
        }
        let mut reading = begin(&stand, &object, LENGTH_SENT, Some(LENGTH_SENT))?;
        let (first, rest) = stored.split_at(1);
        for part in [first, &[], rest] {
            let (status, step) = reading.take_stored(part)?;
            stand.check_object(
                &["OS-033", "OL-041"],
                "5.2, B",
                "stored bytes are taken and are a part",
                &format!("{status:?}, {}", told_step(Some(&step))),
                status == OK && step.kind == StepKind::CPB_OBJECT_READING_PART,
            )?;
        }
        let steps = stand.reads_to_the_end(FROM_ANSWERER, &mut reading, ONE_PACKET, &shelf)?;
        if damaged {
            stand.check_object(
                &["OS-036", "OL-045"],
                "5.3, B",
                "damaged bytes of the storage are a mismatch at the end",
                &told_steps(&steps),
                brings_nothing(steps.last(), StepKind::CPB_OBJECT_READING_MISMATCH),
            )?;
        } else {
            is_whole(&stand, &["OS-033", "OL-041"], &steps, &content, stored.len())?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// What a device has stored is checked as the whole with its last byte, and more than the object has is none of it.
///
/// Requirement: OS-036
/// Requirement: OL-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn stored_content_is_checked_as_a_whole() -> Result<(), Failure> {
    let test = test_name!("stored_content_is_checked_as_a_whole");
    let content = content_of(30);
    let object = object_hash(&content)?;
    let stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let mut reading = begin(&stand, &object, 30, Some(30))?;
    let (first, rest) = content.split_at(29);
    reading.take_stored(first)?;
    let (status, step) = reading.take_stored(rest)?;
    stand.check_object(
        &["OS-036", "OL-041"],
        "5.3",
        "the last stored byte makes the object whole",
        &format!("{status:?}, {}", told_step(Some(&step))),
        status == OK && step.kind == StepKind::CPB_OBJECT_READING_WHOLE,
    )?;
    let mut reading = begin(&stand, &object, 30, Some(30))?;
    let (status, step) = reading.take_stored(&content_of(31))?;
    stand.check_object(
        &["OS-036"],
        "5.3",
        "31 stored bytes of an object of 30 are not the object",
        &format!("{status:?}, {}", told_step(Some(&step))),
        status == OK && brings_nothing(Some(&step), StepKind::CPB_OBJECT_READING_MISMATCH),
    )?;
    let mut reading = begin(&stand, &object, 30, None)?;
    let (status, step) = reading.take_stored(&content_of(31))?;
    stand.check_object(
        &[],
        "5.3",
        "31 stored bytes are too many for a recipient that takes 30 of an object of unknown length",
        &format!("{status:?}, {}", told_step(Some(&step))),
        status == OK && brings_nothing(Some(&step), StepKind::CPB_OBJECT_READING_TOO_LONG) && step.object_length == 31,
    )?;
    stand.finish()
}

/// Each packet of a range may be lost: nothing of the range is taken until another copy of the request brings it whole.
///
/// Requirement: OS-028
/// Requirement: OL-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_range_is_taken_only_whole() -> Result<(), Failure> {
    let test = test_name!("a_range_is_taken_only_whole");
    let content = content_of(LENGTH);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let packets = packets_of_range(u32::try_from(LENGTH).unwrap_or(u32::MAX));
    let count = usize::try_from(packets).unwrap_or_default() + 1;
    for lost in 0..count {
        let mut stand = two(test)?;
        let mut reading = begin(&stand, &object, LENGTH_SENT, None)?;
        let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, LONGEST_RANGE)?;
        stand.settle()?;
        let events = stand.requests(ANSWERER)?;
        let [event] = events.as_slice() else {
            return Err(Failure::from(format!("one request expected, not {events:?}")));
        };
        let (request, _) = stand.asked_object(ANSWERER, event)?;
        stand.send_range(ANSWERER, request, LENGTH_SENT, &content)?;
        let mut arriving = stand.take_from(ANSWERER)?;
        let sent = arriving.len();
        if lost < sent {
            arriving.remove(lost);
        }
        stand.deliver_in_order(ASKER, &arriving)?;
        let step = stand.step_of(ASKER, &mut reading, exchange)?;
        stand.check_object(
            &["OS-028", "OL-038"],
            "5.1, B",
            &format!("without packet {lost} of the {count} of the response nothing is taken"),
            &format!("{sent} packets; {}", told_step(step.as_ref())),
            sent == count && step.is_none() && reading.state()?.offset == 0,
        )?;
        stand.sends_again(exchange)?;
        stand.settle()?;
        stand.serve_objects(ANSWERER, &shelf)?;
        let step = stand.step_of(ASKER, &mut reading, exchange)?;
        is_whole(&stand, &["OL-038"], &step.into_iter().collect::<Vec<_>>(), &content, 0)?;
        stand.finish()?;
    }
    Ok(())
}

/// A recipient is given the fields of an offer, a name that is no text among them, and its answer is one byte in a
/// message of the size the document gives.
///
/// Requirement: OP-002
/// Requirement: OP-003
/// Requirement: OS-004
/// Requirement: OS-057
/// Requirement: OL-001
/// Requirement: OL-002
/// Requirement: OL-003
/// Requirement: OL-004
/// Requirement: OL-022
/// Requirement: OL-023
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_recipient_answers_an_offer_at_once() -> Result<(), Failure> {
    const RESPONSE_SIZE: usize = 10;
    let test = test_name!("a_recipient_answers_an_offer_at_once");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let object = object_hash(b"")?;
    let answers = cpb_object_offer_answer::ALL;
    let texts =
        [(Vec::new(), Vec::new()), (b"hello.txt".to_vec(), b"text/plain".to_vec()), (vec![b'n'; 255], vec![b't'; 255])];
    let mut number = 0;
    for (answer, (name, media_type)) in answers.iter().flat_map(|answer| texts.iter().map(move |texts| (answer, texts)))
    {
        number += 1;
        let object_length = u64::MAX - u64::from(number);
        let (name, media_type) = (name.clone(), media_type.clone());
        let offered =
            Asked::Offer { object: object.clone(), object_length, name: name.clone(), media_type: media_type.clone() };
        let request = stand.plain_request(ASKER, ANSWERER, number, 1, &offered.write())?;
        stand.asks(OBJECT_TRANSFER, &request)?;
        let events = stand.requests(ANSWERER)?;
        let [event] = events.as_slice() else {
            return Err(Failure::from(format!("one offer expected, not {events:?}")));
        };
        let (given, asked) = stand.asked_object(ANSWERER, event)?;
        let status = stand.answer_offer(ANSWERER, given, *answer)?;
        stand.settle()?;
        let taken = stand.plain_messages(ASKER)?;
        let value = u8::try_from(answer.0).unwrap_or_default();
        stand.check_object(
            &["OP-002", "OP-003", "OS-004", "OS-057", "OL-001", "OL-002", "OL-003", "OL-004", "OL-022", "OL-023"],
            "3.1, 7.2",
            &format!("the fields of the offer, and {answer:?} in a response of {RESPONSE_SIZE} bytes"),
            &format!("{status:?}, {asked:?}; {}", told(&taken)),
            status == OK
                && asked.operation == cpb_object_operation::CPB_OBJECT_OPERATION_OFFER
                && (&asked.object, asked.object_length) == (&object, object_length)
                && (asked.name, asked.media_type) == (name, media_type)
                && taken == [Message::response(request.exchange, &[value])]
                && taken.iter().all(|message| message.write().len() == RESPONSE_SIZE),
        )?;
    }
    stand.finish()
}

/// An offer that the application has not answered when it goes on is declined, so that the source does not wait for a
/// person; offers that waited in the queue, and reads, are not.
///
/// Requirement: OP-004
/// Requirement: OS-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_offer_left_open_is_declined() -> Result<(), Failure> {
    let test = test_name!("an_offer_left_open_is_declined");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let object = object_hash(b"")?;
    let offered = Asked::Offer { object: object.clone(), object_length: 0, name: Vec::new(), media_type: Vec::new() };
    let read = stand.plain_request(ASKER, ANSWERER, 1, 1, &Asked::read_of(&object, 0, 1).write())?;
    let offer = stand.plain_request(ASKER, ANSWERER, 2, 1, &offered.write())?;
    stand.asks(OBJECT_TRANSFER, &read)?;
    let mut before = stand.asks(OBJECT_TRANSFER, &offer)?;
    let given = stand.requests(ANSWERER)?;
    before.extend(stand.plain_messages(ASKER)?);
    stand.check_object(
        &["OP-004"],
        "3.1",
        "both requests are given and not answered yet",
        &format!("{} requests; {}", given.len(), told(&before)),
        given.len() == 2 && before.is_empty(),
    )?;
    stand.advance(ANSWERER)?;
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let declined = [answer::DECLINED];
    stand.check_object(
        &["OP-004", "OS-004"],
        "3.1",
        "the offer is declined, and the read still waits",
        &told(&answers),
        answers == [Message::response(offer.exchange, &declined)],
    )?;
    let mut statuses = Vec::new();
    for event in &given {
        let (status, _) = match &event.detail {
            Detail::Request { request, .. } => stand.object_request(ANSWERER, *request)?,
            _ => continue,
        };
        statuses.push(status);
    }
    stand.check_object(
        &["OP-004"],
        "3.1",
        "the read is held, the offer is held no more",
        &format!("{statuses:?}"),
        statuses == [OK, Status::CPB_PROTOCOLS_STATUS_NOT_HELD],
    )?;
    stand.finish()
}

/// A recipient sends each result as the document writes it, and its source takes it; the exchange ends with an empty
/// response.
///
/// Requirement: OS-015
/// Requirement: OS-057
/// Requirement: OL-005
/// Requirement: OL-006
/// Requirement: OL-007
/// Requirement: OL-026
/// Requirement: OL-033
/// Requirement: OS-063
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_recipient_sends_the_result() -> Result<(), Failure> {
    let test = test_name!("a_recipient_sends_the_result");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let object = object_hash(b"")?;
    let size = REQUEST_HEADER + 1 + hash_length()? + 1;
    let results = [
        (Ending::CPB_OBJECT_RESULT_STORED, ending::STORED),
        (Ending::CPB_OBJECT_RESULT_MISMATCH, ending::MISMATCH),
        (Ending::CPB_OBJECT_RESULT_ABANDONED, ending::ABANDONED),
    ];
    for (result, value) in results {
        let (status, exchange) = stand.send_result(ASKER, ANSWERER, &object, result)?;
        stand.sent("cpb_protocols_send_object_result", status)?;
        stand.settle()?;
        let taken = stand.plain_messages(ANSWERER)?;
        let expected = Asked::Ended { object: object.clone(), result: value }.write();
        stand.check_object(
            &["OS-057", "OL-005", "OL-006", "OL-007", "OL-026"],
            "3.3, 7.2",
            &format!("{result:?} in a request of {size} bytes that takes one data packet"),
            &told(&taken),
            matches!(taken.as_slice(), [Message::Request(request)] if request.body == expected
                && request.max_response_length == 1)
                && taken.iter().all(|message| message.write().len() == size),
        )?;
        stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, &[]))?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check_object(
            &["OS-015"],
            "3.3",
            "an empty response ends the exchange",
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE),
        )?;
    }
    let (_, exchange) = stand.send_result(ASKER, ANSWERER, &object, Ending::CPB_OBJECT_RESULT_STORED)?;
    stand.settle()?;
    stand.plain_messages(ANSWERER)?;
    stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, &[0]))?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check_object(
        &["OS-015", "OL-033"],
        "3.3, 8",
        "a response to a result with a byte in it is not understood: no later version adds a field there",
        &told_outcome(ended.as_ref()),
        ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD),
    )?;
    for value in [0, 4, 255, i32::MAX] {
        let value = cpb_object_result(value.try_into().unwrap_or_default());
        let (status, _) = stand.send_result(ASKER, ANSWERER, &object, value)?;
        stand.check_object(
            &[],
            "3.3, 10.3",
            &format!("{value:?} is no result to send"),
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        )?;
    }
    stand.finish()
}

/// A lost offer, a lost answer to it and a lost result are made good by another copy, and do no harm.
///
/// Requirement: OL-037
/// Requirement: OL-046
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn lost_offers_and_results_are_sent_again() -> Result<(), Failure> {
    let test = test_name!("lost_offers_and_results_are_sent_again");
    let shelf = Shelf::default();
    let object = object_hash(b"")?;
    for answer_lost in [false, true] {
        for with_offer in [true, false] {
            let mut stand = two(test)?;
            let (status, exchange) = if with_offer {
                let offer = Offer { object: &object, object_length: 0, name: None, media_type: None };
                stand.offer(ASKER, ANSWERER, &offer)?
            } else {
                stand.send_result(ASKER, ANSWERER, &object, Ending::CPB_OBJECT_RESULT_STORED)?
            };
            stand.sent("the request", status)?;
            if answer_lost {
                stand.settle()?;
                // The answer leaves the responder and never arrives.
                for event in stand.requests(ANSWERER)? {
                    let (request, _) = stand.asked_object(ANSWERER, &event)?;
                    if with_offer {
                        stand.answer_offer(ANSWERER, request, cpb_object_offer_answer::CPB_OBJECT_OFFER_NOTED)?;
                    } else {
                        stand.take_result(ANSWERER, request)?;
                    }
                }
                stand.take_from(ANSWERER)?;
            } else {
                stand.take_from(ASKER)?;
            }
            let without = stand.outcome(ASKER, exchange)?;
            stand.sends_again(exchange)?;
            stand.settle()?;
            stand.serve_objects(ANSWERER, &shelf)?;
            let ended = stand.outcome(ASKER, exchange)?;
            stand.check_object(
                &["OL-037", "OL-046"],
                "B",
                "nothing at first, and with another copy the response",
                &format!("{}; {}", told_outcome(without.as_ref()), told_outcome(ended.as_ref())),
                without.is_none() && ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE),
            )?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// Without transfers in both directions no range arrives, and with them again the same reading goes on.
///
/// Requirement: OL-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_reading_needs_transfers_in_both_directions() -> Result<(), Failure> {
    let test = test_name!("a_reading_needs_transfers_in_both_directions");
    let content = content_of(LENGTH);
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    for (from, to) in [(ASKER, ANSWERER), (ANSWERER, ASKER)] {
        let mut stand = two(test)?;
        let mut reading = begin(&stand, &object, LENGTH_SENT, None)?;
        let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
        stand.settle()?;
        stand.serve_objects(ANSWERER, &shelf)?;
        let mut steps: Vec<Step> = stand.step_of(ASKER, &mut reading, exchange)?.into_iter().collect();
        stand.permit(from, to, false)?;
        let (status, exchange) = stand.ask_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
        stand.settle()?;
        for event in stand.requests(ANSWERER)? {
            let (request, _) = stand.asked_object(ANSWERER, &event)?;
            stand.send_range(ANSWERER, request, LENGTH_SENT, content.get(1007..).unwrap_or_default())?;
        }
        stand.settle()?;
        let step = if status == OK { stand.step_of(ASKER, &mut reading, exchange)? } else { None };
        stand.check_object(
            &["OL-047"],
            "B",
            "no range arrives while one direction is forbidden",
            &format!("{status:?}; {}", told_step(step.as_ref())),
            step.is_none() && reading.state()?.offset == u64::from(ONE_PACKET),
        )?;
        stand.permit(from, to, true)?;
        steps.extend(stand.reads_to_the_end(FROM_ANSWERER, &mut reading, ONE_PACKET, &shelf)?);
        is_whole(&stand, &["OL-047"], &steps, &content, 0)?;
        stand.finish()?;
    }
    Ok(())
}

/// The object hash is that of the content alone, in whatever parts it is given; another content has another one. A hash
/// that is finished leaves nothing in its memory and takes no more.
///
/// Requirement: OP-001
/// Requirement: OS-001
/// Requirement: OS-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_object_hash_is_that_of_the_content() -> Result<(), Failure> {
    let test = test_name!("an_object_hash_is_that_of_the_content");
    let stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let suite = suite_of_the_run()?;
    let content = content_of(LENGTH);
    let whole = object_hash(&content)?;
    for part in [1, 7, 64, 136, 1007, LENGTH] {
        let hash = hash_of_parts(suite, content.chunks(part))?;
        stand.check_object(
            &["OS-001", "OS-036"],
            "2.3, 5.3",
            &format!("parts of {part} bytes have the hash of the whole"),
            &format!("{hash:02x?}"),
            hash == whole,
        )?;
    }
    let references = [stand.reference(ASKER)?, stand.reference(ANSWERER)?];
    let other = object_hash(content.get(1..).unwrap_or_default())?;
    stand.check_object(
        &["OP-001", "OS-001"],
        "2.3",
        "another content has another hash, and no device is named by one",
        &format!("{other:02x?}"),
        other != whole && !references.contains(&whole) && whole.len() == hash_length()?,
    )?;
    let mut hasher = Hasher::begin(suite).map_err(|status| format!("cpb_object_hasher_init: {status:?}"))?;
    hasher.take(&content);
    hasher.finish()?;
    // The mark by which later calls are refused is all that may stay, one word.
    let left = hasher.bytes_left();
    let again = (hasher.take(b"a"), hasher.finish()?.0);
    let ended = Status::CPB_PROTOCOLS_STATUS_WRONG_STATE;
    stand.check_object(
        &[],
        "2.3",
        "a finished hash takes no more and leaves no more than a mark",
        &format!("{again:?}, {left} bytes"),
        again == (ended, ended) && left <= size_of::<usize>(),
    )?;
    stand.finish()
}

/// A reading that is wiped leaves nothing in its memory and refuses every call.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_wiped_reading_leaves_nothing() -> Result<(), Failure> {
    let test = test_name!("a_wiped_reading_leaves_nothing");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let content = content_of(30);
    let mut reading = begin(&stand, &object_hash(&content)?, 30, Some(30))?;
    reading.take_stored(&content_of(10))?;
    let (status, left) = reading.wipe();
    let (asked, _) = stand.ask_range(FROM_ANSWERER, &mut reading, 1)?;
    let (stored, _) = reading.take_stored(b"a")?;
    let (wiped, _) = reading.wipe();
    let ended = Status::CPB_PROTOCOLS_STATUS_WRONG_STATE;
    stand.check_object(
        &[],
        "5",
        "the wipe leaves no more than a mark, and every later call is refused",
        &format!("{status:?}, {left} bytes; {asked:?}, {stored:?}, {wiped:?}"),
        status == OK && left <= size_of::<usize>() && [asked, stored, wiped] == [ended; 3],
    )?;
    stand.finish()
}

/// The calls of Request and Response refuse the protocol, and a cipher suite that nobody assigned has no object hash.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn only_the_calls_of_the_protocol_send_in_it() -> Result<(), Failure> {
    let test = test_name!("only_the_calls_of_the_protocol_send_in_it");
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    let body = Asked::read_of(&object_hash(b"")?, 0, 1).write();
    let calls = [
        ("a request", stand.request(ASKER, ANSWERER, OBJECT_TRANSFER, 1, &body)?.0),
        ("a notification", stand.notify(ASKER, ANSWERER, OBJECT_TRANSFER, &body)?.0),
        ("a transfer", stand.open_transfer(ASKER, ANSWERER, 1, OBJECT_TRANSFER)?.0),
    ];
    stand.settle()?;
    let taken = stand.plain_messages(ANSWERER)?;
    for (call, status) in calls {
        stand.check_object(
            &[],
            "3",
            &format!("{call} of the application in Object Transfer is refused"),
            &format!("{status:?}; {}", told(&taken)),
            status == Status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL && taken.is_empty(),
        )?;
    }
    for suite in [0, 0xFFFF] {
        let begun = Hasher::begin(cpb_cipher_suite(suite));
        stand.check_object(
            &[],
            "2.3",
            "a cipher suite that nobody assigned is refused",
            &format!("{:?}", begun.as_ref().err()),
            matches!(begun, Err(status) if status != OK),
        )?;
    }
    let longest = usize::try_from(range_length(LONGEST_RESPONSE)).unwrap_or_default();
    stand.check_object(
        &["OS-027"],
        "5.1",
        "the library and the tests count alike",
        &longest.to_string(),
        longest == range_of_packets(4),
    )?;
    stand.finish()
}
