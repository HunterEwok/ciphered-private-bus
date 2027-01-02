// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The recipient of an object (`object-transfer.md` 5): what it takes, in which order, and when a reading
//! ends.

use crate::unit_object_transfer::{CONTENT, hash_of, requester};
use crate::unit_scripted::*;
use crate::*;

const LENGTH: u64 = 21;
const FIRST_EXCHANGE: u32 = 1;
/// The bytes of a range of these tests.
const RANGE: u32 = 8;
/// [`RANGE`] as the bytes of a slice.
const PART: usize = 8;

fn reading(greatest_length: u64, object_length: Option<u64>) -> ObjectReading {
    let bench = requester(FIRST_EXCHANGE);
    ObjectReading::new(&bench.device, hash_of(CONTENT), greatest_length, object_length).unwrap()
}

fn response(object_length: u64, data: &[u8]) -> Vec<u8> {
    [object_length.to_be_bytes().as_slice(), data].concat()
}

/// Asks for the next range and takes `body` as its response.
fn answered<'a>(bench: &mut Bench, reading: &mut ObjectReading, body: &'a [u8]) -> ReadingStep<'a> {
    let exchange = reading.ask(&mut bench.protocols, &mut bench.device, NOW, &device(FIRST), RANGE).unwrap();
    // The application gives up each exchange here, so that the next one has its place.
    bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
    assert!(reading.waits_for(exchange));
    let step = reading.take(exchange, &Outcome::Response(body));
    assert!(!reading.waits_for(exchange));
    step
}

#[test]
fn an_object_is_read_from_its_beginning() {
    let mut bench = requester(FIRST_EXCHANGE);
    let mut reading = reading(LENGTH, None);
    assert_eq!((reading.object(), reading.object_length(), reading.offset()), (&hash_of(CONTENT), None, 0));
    let mut offset = 0;
    for data in CONTENT.chunks(PART) {
        let body = response(LENGTH, data);
        let step = answered(&mut bench, &mut reading, &body);
        let expected =
            if data.len() == PART { ReadingStep::Part { offset, data } } else { ReadingStep::Whole { offset, data } };
        assert_eq!(step, expected);
        offset += u64::try_from(data.len()).unwrap();
        assert_eq!((reading.object_length(), reading.offset()), (Some(LENGTH), offset));
    }
    // It has ended.
    let again = reading.ask(&mut bench.protocols, &mut bench.device, NOW, &device(FIRST), RANGE);
    assert_eq!(again, Err(Refusal::AlreadyDecided));
    assert_eq!(reading.take_stored(b""), Err(Refusal::AlreadyDecided));
}

#[test]
fn a_content_with_another_hash_is_a_mismatch() {
    let mut bench = requester(FIRST_EXCHANGE);
    let mut other = CONTENT.to_vec();
    other[0] ^= 1;
    let mut reading = reading(LENGTH, None);
    let (stored, rest) = other.split_at(other.len() - PART);
    assert_eq!(reading.take_stored(stored), Ok(ReadingStep::Part { offset: 0, data: stored }));
    assert_eq!(answered(&mut bench, &mut reading, &response(LENGTH, rest)), ReadingStep::Mismatch);
    let again = reading.ask(&mut bench.protocols, &mut bench.device, NOW, &device(FIRST), RANGE);
    assert_eq!(again, Err(Refusal::AlreadyDecided));
}

#[test]
fn two_lengths_of_an_object_are_a_mismatch() {
    let mut bench = requester(FIRST_EXCHANGE);
    // The offer and the response.
    let mut offered = reading(u64::MAX, Some(LENGTH));
    let data = &CONTENT[..PART];
    assert_eq!(answered(&mut bench, &mut offered, &response(LENGTH + 1, data)), ReadingStep::Mismatch);
    // Two responses.
    let mut asked = reading(u64::MAX, None);
    assert!(matches!(answered(&mut bench, &mut asked, &response(LENGTH, data)), ReadingStep::Part { .. }));
    assert_eq!(answered(&mut bench, &mut asked, &response(LENGTH + 1, data)), ReadingStep::Mismatch);
}

#[test]
fn an_object_above_the_greatest_length_is_not_taken() {
    let mut bench = requester(FIRST_EXCHANGE);
    let greatest = LENGTH - 1;
    let offered = ObjectReading::new(&bench.device, hash_of(CONTENT), greatest, Some(LENGTH));
    assert_eq!(offered.err(), Some(Refusal::TooLong));
    let mut reading = reading(greatest, None);
    let body = response(LENGTH, &CONTENT[..PART]);
    let step = answered(&mut bench, &mut reading, &body);
    assert_eq!(step, ReadingStep::TooLong { object_length: LENGTH });
    let again = reading.ask(&mut bench.protocols, &mut bench.device, NOW, &device(FIRST), RANGE);
    assert_eq!(again, Err(Refusal::AlreadyDecided));
}

#[test]
fn an_answer_that_is_none_changes_nothing() {
    let mut bench = requester(FIRST_EXCHANGE);
    let mut reading = reading(LENGTH, None);
    for wrong in [
        // No length, no data, more than the range, more than the object.
        b"".to_vec(),
        response(LENGTH, b""),
        response(LENGTH, &CONTENT[..=PART]),
        response(1, &CONTENT[..PART]),
    ] {
        assert_eq!(answered(&mut bench, &mut reading, &wrong), ReadingStep::NotUnderstood);
        assert_eq!((reading.object_length(), reading.offset()), (None, 0));
    }
    let exchange = reading.ask(&mut bench.protocols, &mut bench.device, NOW, &device(FIRST), RANGE).unwrap();
    assert_eq!(reading.take(exchange, &Outcome::NotUnderstood), ReadingStep::NotUnderstood);
    // After each of them the application can ask again.
    assert!(matches!(
        answered(&mut bench, &mut reading, &response(LENGTH, &CONTENT[..PART])),
        ReadingStep::Part { .. }
    ));
}

#[test]
fn only_the_range_asked_for_last_is_taken() {
    let mut bench = requester(FIRST_EXCHANGE);
    let mut reading = reading(LENGTH, None);
    let (protocols, core) = (&mut bench.protocols, &mut bench.device);
    let earlier = reading.ask(protocols, core, NOW, &device(FIRST), RANGE).unwrap();
    let later = reading.ask(protocols, core, NOW, &device(SECOND), RANGE).unwrap();
    let body = response(LENGTH, &CONTENT[..PART]);
    assert_eq!(reading.take(earlier, &Outcome::Response(&body)), ReadingStep::OfAnotherExchange);
    assert!(matches!(reading.take(later, &Outcome::Response(&body)), ReadingStep::Part { .. }));
    assert_eq!(reading.take(later, &Outcome::Response(&body)), ReadingStep::OfAnotherExchange);
}

#[test]
fn a_reading_goes_on_after_a_restart() {
    let mut whole = reading(LENGTH, Some(LENGTH));
    for part in CONTENT[..PART * 2].chunks(PART) {
        assert!(matches!(whole.take_stored(part), Ok(ReadingStep::Part { .. })));
    }
    assert_eq!(whole.offset(), 16);
    assert!(matches!(whole.take_stored(&CONTENT[PART * 2..]), Ok(ReadingStep::Whole { .. })));
    // More bytes than the object has.
    let mut reading = reading(LENGTH, Some(LENGTH));
    assert_eq!(reading.take_stored(&[CONTENT, b"!"].concat()), Ok(ReadingStep::Mismatch));
}

#[test]
fn stored_bytes_beyond_the_greatest_length_are_those_of_an_object_that_is_too_long() {
    let mut reading = reading(LENGTH, None);
    assert!(matches!(reading.take_stored(&CONTENT[..PART]), Ok(ReadingStep::Part { .. })));
    let rest = [&CONTENT[PART..], b"!"].concat();
    assert_eq!(reading.take_stored(&rest), Ok(ReadingStep::TooLong { object_length: LENGTH + 1 }));
    assert_eq!(reading.take_stored(b""), Err(Refusal::AlreadyDecided));
}

#[test]
fn an_empty_object_is_read() {
    let mut bench = requester(FIRST_EXCHANGE);
    let mut reading = ObjectReading::new(&bench.device, hash_of(b""), 0, Some(0)).unwrap();
    assert_eq!(answered(&mut bench, &mut reading, &response(0, b"")), ReadingStep::Whole { offset: 0, data: b"" });
}

#[test]
fn a_reading_needs_a_group_and_a_hash_of_its_suite() {
    let mut bench = requester(FIRST_EXCHANGE);
    let short = ObjectHash::new(&[1; 31]).unwrap();
    assert_eq!(ObjectReading::new(&bench.device, short, 1, None).err(), Some(Refusal::InvalidArgument));
    bench.device.group = GroupData::default();
    assert_eq!(ObjectReading::new(&bench.device, hash_of(b""), 1, None).err(), Some(Refusal::NotReady));
    assert_eq!(ObjectReading::of_application_data(&bench.device).err(), Some(Refusal::NotReady));
}

#[test]
fn application_data_are_read_by_the_hash_of_the_group_state() {
    let mut bench = requester(FIRST_EXCHANGE);
    // Zeros say that the group has none.
    assert!(ObjectReading::of_application_data(&bench.device).unwrap().is_none());
    bench.device.group.application_data_hash = hash_of(CONTENT);
    let mut reading = ObjectReading::of_application_data(&bench.device).unwrap().unwrap();
    assert_eq!(reading.object(), &hash_of(CONTENT));
    // Longer than application data can be: the same as data that are not those.
    let body = response(MAX_APPLICATION_DATA_LENGTH + 1, &CONTENT[..PART]);
    assert_eq!(answered(&mut bench, &mut reading, &body), ReadingStep::Mismatch);
}
