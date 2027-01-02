// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Object Transfer: the examples of `object-transfer.md` Appendix A byte for byte, the bodies that do
//! not follow the specification, and what a source and a recipient do (3, 4).

use cpb::codec::CipherSuite;
use cpb::device::log::KeyReference;

use crate::object_transfer::{follows_request, refused_request};
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

/// The object of the examples (Appendix A).
pub(crate) const CONTENT: &[u8] = b"Hello from the lamp.\n";
const OFFER_EXCHANGE: u32 = 50;
const READ_EXCHANGE: u32 = 51;
const RESULT_EXCHANGE: u32 = 52;
const ERROR_EXCHANGE: u32 = 53;
/// Where the read of the example begins.
const READ_OFFSET: u64 = 6;
/// Bytes of a data packet of the response to a read that carry data.
const ONE_PACKET_OF_DATA: usize = 1007;
const HASH: usize = 32;
const TRANSFER: u32 = 1;

const OFFER_REQUEST: &str = "01 00000007 00000032 00000003 00000001
    01 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
    0000000000000015 09 68656c6c6f2e747874 0a 746578742f706c61696e";
const OFFER_RESPONSE: &str = "02 00000007 00000032 01";
const READ_REQUEST: &str = "01 00000007 00000033 00000003 00000001
    02 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
    0000000000000006 000003ef";
const READ_RESPONSE: &str = "02 00000007 00000033 0000000000000015 66726f6d20746865206c616d702e0a";
const RESULT_REQUEST: &str = "01 00000007 00000034 00000003 00000001
    03 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde 01";
const RESULT_RESPONSE: &str = "02 00000007 00000034";
const ERROR: &str = "03 00000007 00000035 8001";

pub(crate) fn hash_of(content: &[u8]) -> ObjectHash {
    let mut hasher = ObjectHasher::new(CipherSuite::P256ChaCha20Poly1305Sha256).unwrap();
    hasher.update(content);
    hasher.finish()
}

fn offer() -> ObjectOffer<'static> {
    ObjectOffer {
        object: hash_of(CONTENT),
        object_length: u64::try_from(CONTENT.len()).unwrap(),
        name: "hello.txt",
        media_type: "text/plain",
    }
}

/// A device that answers Object Transfer and takes responses of three packets.
pub(crate) fn bench() -> Bench {
    let mut bench = Bench::new(limits());
    let longest_response = limits().longest_message_taken;
    let definition = ProtocolDefinition::object_transfer(true, longest_response);
    bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    bench.device.calls.clear();
    bench
}

/// A device with the boot count of the requester of the examples, whose next exchange has the number
/// `exchange`, with a device that has that of the responder.
pub(crate) fn requester(exchange: u32) -> Bench {
    let mut bench = bench();
    bench.device.state.boot_count = PEER_BOOT;
    for (_, peer) in &mut bench.device.peers {
        peer.boot_count = BOOT;
    }
    // The first call in a session forgets what an earlier one left.
    bench.protocols.advance(&mut bench.device, NOW);
    bench.protocols.last_exchange =
        Some(ExchangeId { boot_count: PEER_BOOT, exchange_number: exchange.checked_sub(1).unwrap() });
    bench
}

/// The one request that the application has to answer.
fn polled(bench: &mut Bench) -> RequestHandle {
    match bench.seen().as_slice() {
        [Seen::Request { request, mode: RequestMode::Idempotent, .. }] => *request,
        other => panic!("one request expected: {other:?}"),
    }
}

fn given(bench: &mut Bench, message: &[u8]) -> RequestHandle {
    bench.message(FIRST, TRANSFER, OBJECT_TRANSFER, message);
    polled(bench)
}

/// The bytes of a message after its header.
fn body_of(message: &str) -> Vec<u8> {
    let message = hex(message);
    let header = if message[0] == 1 { REQUEST_HEADER_LENGTH } else { EXCHANGE_HEADER_LENGTH };
    message[header..].to_vec()
}

fn exchange(exchange_number: u32) -> ExchangeId {
    ExchangeId { boot_count: PEER_BOOT, exchange_number }
}

#[test]
fn each_cipher_suite_has_its_hash() {
    // The content and its SHA-256 hash are those of `object-transfer.md` Appendix A. The reference values of
    // the other hash functions were computed with independent implementations: SHA-384 and SM3 with OpenSSL,
    // Streebog-256 (GOST R 34.11-2012) with the Python package gostcrypto.
    let sha256 = "9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde";
    let all = [
        (cfg!(feature = "suite-0x0001"), CipherSuite::P256ChaCha20Poly1305Sha256, sha256),
        (cfg!(feature = "suite-0x0002"), CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256, sha256),
        (cfg!(feature = "suite-0x0003"), CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256, sha256),
        (
            cfg!(feature = "suite-0x0004"),
            CipherSuite::MlDsa87MlKem1024Aes256GcmSha384,
            "6d33bbed98d77c16d0d67d32d5697dc8316d2e401b6e25595f857467b7f56788698b0fc8e2ec0ec136e0a3a9a5f55a36",
        ),
        (
            cfg!(feature = "suite-0x0005"),
            CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
            "aeda0116b45fa97a1cba3778b2da2a9689459f2fd91965b3df527f76e2e20488",
        ),
        (
            cfg!(feature = "suite-0x0006"),
            CipherSuite::Sm2Sm4GcmSm3,
            "d451fda58c1a1e89f1fc0a8375b2316facf200f093347d1588ff2dbf0b344a25",
        ),
    ];
    for (built, suite, hash) in all {
        let Some(mut hasher) = ObjectHasher::new(suite).ok() else {
            assert!(!built, "{suite:?}");
            assert_eq!(ObjectHasher::new(suite).err(), Some(Refusal::SuiteNotBuilt));
            continue;
        };
        assert!(built, "{suite:?}");
        for part in CONTENT.chunks(4) {
            hasher.update(part);
        }
        assert_eq!(hasher.finish().as_bytes(), hex(hash), "{suite:?}");
        assert_eq!(hasher.finish().as_bytes().len(), suite.lengths().hash);
    }
}

#[test]
fn an_offer_is_that_of_the_example() {
    let mut source = requester(OFFER_EXCHANGE);
    let sent = source.protocols.send_object_offer(&mut source.device, NOW, &device(FIRST), &offer());
    assert_eq!(sent, Ok(exchange(OFFER_EXCHANGE)));
    assert_eq!(source.sent(), [hex(OFFER_REQUEST)]);
    source.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex(OFFER_RESPONSE));
    let Some(ProtocolEvent::ExchangeEnded { outcome: Outcome::Response(body), .. }) = source.protocols.poll_event()
    else {
        panic!("no response");
    };
    assert_eq!(OfferAnswer::read(body), Some(OfferAnswer::Noted));

    let mut recipient = bench();
    let request = given(&mut recipient, &hex(OFFER_REQUEST));
    assert_eq!(recipient.protocols.object_request(request), Some(ObjectRequest::Offer(offer())));
    let noted = recipient
        .protocols
        .answer_object_offer(&mut recipient.device, NOW, request, OfferAnswer::Noted)
        .unwrap()
        .unwrap();
    assert_eq!((noted.source(), noted.object()), (&device(FIRST), &hash_of(CONTENT)));
    assert_eq!(noted, NotedOffer::kept(device(FIRST), hash_of(CONTENT)));
    assert_eq!(recipient.sent(), [hex(OFFER_RESPONSE)]);
    assert_eq!(recipient.protocols.object_request(request), None);
}

#[test]
fn a_read_is_that_of_the_example() {
    let mut recipient = requester(READ_EXCHANGE);
    let mut reading = ObjectReading::new(&recipient.device, hash_of(CONTENT), u64::MAX, None).unwrap();
    let (stored, rest) = CONTENT.split_at(usize::try_from(READ_OFFSET).unwrap());
    assert_eq!(reading.take_stored(stored), Ok(ReadingStep::Part { offset: 0, data: stored }));
    let asked = reading
        .ask(&mut recipient.protocols, &mut recipient.device, NOW, &device(FIRST), object_range_length(1))
        .unwrap();
    assert_eq!(recipient.sent(), [hex(READ_REQUEST)]);
    recipient.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex(READ_RESPONSE));
    let Some(ProtocolEvent::ExchangeEnded { exchange, outcome, .. }) = recipient.protocols.poll_event() else {
        panic!("no outcome");
    };
    assert_eq!(exchange, asked);
    assert_eq!(reading.take(exchange, &outcome), ReadingStep::Whole { offset: READ_OFFSET, data: rest });

    let mut source = bench();
    let request = given(&mut source, &hex(READ_REQUEST));
    assert_eq!(
        source.protocols.object_request(request),
        Some(ObjectRequest::Read { object: hash_of(CONTENT), offset: READ_OFFSET, longest_data: ONE_PACKET_OF_DATA })
    );
    let length = offer().object_length;
    let sent = source.protocols.send_object_range(&mut source.device, NOW, request, length, rest);
    assert_eq!(sent, Ok(Some(rest.len())));
    assert_eq!(source.sent(), [hex(READ_RESPONSE)]);
}

#[test]
fn a_result_is_that_of_the_example() {
    let mut recipient = requester(RESULT_EXCHANGE);
    let noted = NotedOffer::kept(device(FIRST), hash_of(CONTENT));
    let sent = recipient.protocols.send_object_result(&mut recipient.device, NOW, &noted, ObjectResult::Stored);
    assert_eq!(sent, Ok(exchange(RESULT_EXCHANGE)));
    assert_eq!(recipient.sent(), [hex(RESULT_REQUEST)]);
    recipient.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex(RESULT_RESPONSE));
    assert_eq!(recipient.seen(), [Seen::Response { exchange: exchange(RESULT_EXCHANGE), body: Vec::new() }]);

    let mut source = bench();
    let request = given(&mut source, &hex(RESULT_REQUEST));
    let result = ObjectResult::Stored;
    assert_eq!(
        source.protocols.object_request(request),
        Some(ObjectRequest::Result { object: hash_of(CONTENT), result })
    );
    let taken = source.protocols.take_object_result(&mut source.device, NOW, request);
    assert_eq!(taken, Ok((hash_of(CONTENT), result)));
    assert_eq!(source.sent(), [hex(RESULT_RESPONSE)]);
}

#[test]
fn an_object_that_is_not_given_is_refused_without_a_cause() {
    let mut source = bench();
    let mut read = hex(READ_REQUEST);
    read[8] = u8::try_from(ERROR_EXCHANGE).unwrap();
    let request = given(&mut source, &read);
    let code = ErrorCode::OBJECT_NOT_AVAILABLE;
    // The diagnostics of this device are in debug mode.
    source.protocols.send_error(&mut source.device, NOW, request, code, "not for this device").unwrap();
    assert_eq!(source.sent(), [hex(ERROR)]);
    // The log of this device has the cause in each mode.
    let refused = |source: &mut Bench| {
        let record = source.protocols.poll_log().unwrap();
        assert_eq!((record.cause, record.code), (LogCause::AnsweredWithError, Some(code)));
        assert_eq!((record.device, record.protocol), (device(FIRST), OBJECT_TRANSFER));
        assert_eq!(source.protocols.poll_log(), None);
    };
    refused(&mut source);
    source.protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    source.message(FIRST, TRANSFER + 1, OBJECT_TRANSFER, &read);
    let request = polled(&mut source);
    source.protocols.send_error(&mut source.device, NOW, request, code, "not for this device").unwrap();
    assert_eq!(source.sent(), [hex(ERROR)]);
    refused(&mut source);

    let mut recipient = requester(ERROR_EXCHANGE);
    let mut reading = ObjectReading::new(&recipient.device, hash_of(CONTENT), u64::MAX, None).unwrap();
    reading.ask(&mut recipient.protocols, &mut recipient.device, NOW, &device(FIRST), 1).unwrap();
    recipient.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex(ERROR));
    let Some(ProtocolEvent::ExchangeEnded { exchange, outcome, .. }) = recipient.protocols.poll_event() else {
        panic!("no outcome");
    };
    assert_eq!(outcome, Outcome::Error { code, execution: Execution::NotExecuted, diagnostic: "" });
    assert_eq!(reading.take(exchange, &outcome), ReadingStep::Refused(code));
}

#[test]
fn an_offset_beyond_the_object_is_refused() {
    let mut source = bench();
    let request = given(&mut source, &hex(READ_REQUEST));
    let shorter = READ_OFFSET - 1;
    assert_eq!(source.protocols.send_object_range(&mut source.device, NOW, request, shorter, b""), Ok(None));
    let sent = source.sent();
    assert_eq!(sent[0][..11], [hex("03 00000007 00000033"), hex("8002")].concat());
    assert_eq!(object_transfer::execution(ErrorCode::RANGE_NOT_SATISFIABLE), Execution::NotExecuted);
    assert_eq!(source.causes(), [LogCause::AnsweredWithError]);
}

#[test]
fn the_end_of_an_object_is_an_empty_range() {
    let mut source = bench();
    let request = given(&mut source, &hex(READ_REQUEST));
    assert_eq!(source.protocols.send_object_range(&mut source.device, NOW, request, READ_OFFSET, b""), Ok(Some(0)));
    assert_eq!(source.sent(), [hex("02 00000007 00000033 0000000000000006")]);
}

#[test]
fn a_source_gives_at_least_a_byte_and_none_beyond_the_object() {
    let mut source = bench();
    let request = given(&mut source, &hex(READ_REQUEST));
    let length = offer().object_length;
    let rest = &CONTENT[usize::try_from(READ_OFFSET).unwrap()..];
    let too_much = [rest, b"!"].concat();
    for wrong in [b"".as_slice(), &too_much] {
        let sent = source.protocols.send_object_range(&mut source.device, NOW, request, length, wrong);
        assert_eq!(sent, Err(Refusal::InvalidArgument));
    }
    assert_eq!(source.sent(), Vec::<Vec<u8>>::new());
    // A range may be shorter than asked for.
    assert_eq!(source.protocols.send_object_range(&mut source.device, NOW, request, length, &rest[..1]), Ok(Some(1)));
}

#[test]
fn a_range_is_no_longer_than_asked_for_and_than_its_packets() {
    let read = |length: u32, packets: u32| {
        let mut message = hex(READ_REQUEST);
        message[13..17].copy_from_slice(&packets.to_be_bytes());
        let end = message.len();
        message[end - size_of::<u32>()..].copy_from_slice(&length.to_be_bytes());
        message
    };
    let object = vec![1; 10_000];
    let longest_sent = object_range_length(limits().longest_message_sent);
    for (length, packets, given_length) in [
        (1, 1, 1),
        (object_range_length(1), 1, object_range_length(1)),
        // The requester takes fewer packets than the range has.
        (u32::MAX, 1, object_range_length(1)),
        (u32::MAX, 2, object_range_length(2)),
        // This device sends fewer.
        (u32::MAX, u32::MAX, longest_sent),
    ] {
        let mut source = bench();
        let request = given(&mut source, &read(length, packets));
        let given_length = usize::try_from(given_length).unwrap();
        let Some(ObjectRequest::Read { longest_data, .. }) = source.protocols.object_request(request) else {
            panic!("no read");
        };
        assert_eq!(longest_data, given_length);
        let object_length = READ_OFFSET + u64::try_from(object.len()).unwrap();
        let sent = source.protocols.send_object_range(&mut source.device, NOW, request, object_length, &object);
        assert_eq!(sent, Ok(Some(given_length)), "{length} {packets}");
    }
}

#[test]
fn a_range_fills_its_packets() {
    assert_eq!(object_range_length(0), 0);
    assert_eq!(object_range_length(1), 1007);
    assert_eq!(object_range_length(3), 3 * 1024 - 17);
    // A length has 32 bits: more packets than the longest range needs give this range.
    let full = u32::MAX / 1024 + 1;
    assert_eq!(object_range_length(full), u32::MAX - 16);
    assert_eq!([object_range_length(full + 1), object_range_length(u32::MAX)], [u32::MAX; 2]);
    // A read says how many packets its response has: it has one more as soon as a byte does not fit.
    for (length, packets) in [(1, 1), (object_range_length(1), 1), (object_range_length(1) + 1, 2)] {
        let mut recipient = requester(READ_EXCHANGE);
        let mut reading = ObjectReading::new(&recipient.device, hash_of(CONTENT), u64::MAX, None).unwrap();
        reading.ask(&mut recipient.protocols, &mut recipient.device, NOW, &device(FIRST), length).unwrap();
        assert_eq!(recipient.sent()[0][13..17], u32::to_be_bytes(packets));
    }
    let mut recipient = requester(READ_EXCHANGE);
    let mut reading = ObjectReading::new(&recipient.device, hash_of(CONTENT), u64::MAX, None).unwrap();
    for length in [0, object_range_length(3) + 1, u32::MAX] {
        let asked = reading.ask(&mut recipient.protocols, &mut recipient.device, NOW, &device(FIRST), length);
        assert_eq!(asked, Err(Refusal::InvalidArgument), "{length}");
    }
}

#[test]
fn bytes_behind_a_request_are_skipped() {
    for message in [OFFER_REQUEST, READ_REQUEST, RESULT_REQUEST] {
        let body = body_of(message);
        let longer = [body.as_slice(), b"later"].concat();
        assert_eq!(refused_request(&longer, HASH), None);
        let mut source = bench();
        let exact = given(&mut source, &hex(message));
        let exact = format!("{:?}", source.protocols.object_request(exact).unwrap());
        let mut source = bench();
        let with_more = given(&mut source, &[hex(message).as_slice(), b"later"].concat());
        assert_eq!(format!("{:?}", source.protocols.object_request(with_more).unwrap()), exact);
    }
}

#[test]
fn a_request_that_does_not_follow_the_specification_is_refused() {
    let malformed = Some((ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody));
    let not_supported = Some((ErrorCode::NOT_SUPPORTED, LogCause::OperationNotSupported));
    for message in [OFFER_REQUEST, READ_REQUEST, RESULT_REQUEST] {
        let body = body_of(message);
        assert_eq!(refused_request(&body, HASH), None);
        for cut in 0..body.len() {
            assert_eq!(refused_request(&body[..cut], HASH), malformed, "{message} cut at {cut}");
        }
        // In a group with a longer hash the same bytes are another body.
        assert_eq!(refused_request(&body[..HASH], HASH + 16), malformed);
    }
    for operation in [0, 4, u8::MAX] {
        assert_eq!(refused_request(&[operation], HASH), not_supported);
    }
    let mut nothing = body_of(READ_REQUEST);
    let end = nothing.len();
    nothing[end - size_of::<u32>()..].fill(0);
    assert_eq!(refused_request(&nothing, HASH), malformed);

    let offer = body_of(OFFER_REQUEST);
    let name = 1 + HASH + size_of::<u64>() + 1;
    let media_type = offer.len() - 1;
    let with = |position: usize, byte: u8| {
        let mut offer = offer.clone();
        offer[position] = byte;
        refused_request(&offer, HASH)
    };
    assert_eq!(with(name, 0xFF), malformed, "a name that is not UTF-8");
    assert_eq!(with(media_type, 0xFF), malformed, "a type that is not ASCII");

    // The requester gets the error, and the application nothing.
    for (body, code, cause) in [
        (b"".as_slice(), ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody),
        (b"\x04".as_slice(), ErrorCode::NOT_SUPPORTED, LogCause::OperationNotSupported),
    ] {
        let mut source = bench();
        source.message(FIRST, TRANSFER, OBJECT_TRANSFER, &request(ERROR_EXCHANGE, BOOT, 1, body));
        assert_eq!(source.seen(), []);
        assert_eq!(source.sent(), [error(ERROR_EXCHANGE, code, Some(cause))]);
        assert_eq!(source.causes(), [cause]);
    }
}

#[test]
fn want_of_a_place_is_found_before_the_body_is_read() {
    let mut source = bench();
    let places = u32::try_from(limits().max_messages_per_sender).unwrap();
    for number in 1..=places {
        source.message(FIRST, number, OBJECT_TRANSFER, &request(number, BOOT, 1, &body_of(READ_REQUEST)));
    }
    source.sent();
    source.message(FIRST, places + 1, OBJECT_TRANSFER, &request(places + 1, BOOT, 1, b""));
    assert_eq!(source.sent(), [error(places + 1, ErrorCode::BUSY, source.causes().last().copied())]);
}

#[test]
fn an_answer_follows_its_request() {
    let (offer, read, result) = (body_of(OFFER_REQUEST), body_of(READ_REQUEST), body_of(RESULT_REQUEST));
    assert!(follows_request(&offer, &body_of(OFFER_RESPONSE), HASH));
    assert!(follows_request(&offer, b"\x01later", HASH));
    assert!(!follows_request(&offer, b"", HASH));
    assert!(follows_request(&result, b"", HASH));
    assert!(!follows_request(&result, b"\x01", HASH));
    let answer = body_of(READ_RESPONSE);
    assert!(follows_request(&read, &answer, HASH));
    // Fewer bytes than there are, but at least one.
    let length = size_of::<u64>();
    assert!(follows_request(&read, &answer[..=length], HASH));
    assert!(!follows_request(&read, &answer[..length], HASH));
    assert!(!follows_request(&read, &answer[..length - 1], HASH));
    // More than the object has.
    assert!(!follows_request(&read, &[answer.as_slice(), b"!"].concat(), HASH));
    // None at the end of the object, and an object that ends before the offset.
    assert!(follows_request(&read, &READ_OFFSET.to_be_bytes(), HASH));
    assert!(!follows_request(&read, &(READ_OFFSET - 1).to_be_bytes(), HASH));
    // More than was asked for.
    let long = [u64::MAX.to_be_bytes().as_slice(), &vec![0; ONE_PACKET_OF_DATA]].concat();
    assert!(follows_request(&read, &long, HASH));
    assert!(!follows_request(&read, &[long.as_slice(), &[0]].concat(), HASH));
}

#[test]
fn an_answer_that_does_not_follow_is_not_understood() {
    let mut source = requester(OFFER_EXCHANGE);
    let sent = source.protocols.send_object_offer(&mut source.device, NOW, &device(FIRST), &offer()).unwrap();
    source.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex("02 00000007 00000032"));
    assert_eq!(source.seen(), [Seen::NotUnderstood { exchange: sent }]);
}

#[test]
fn an_unknown_value_is_read_as_the_specification_says() {
    for (value, answer) in [
        (1, OfferAnswer::Noted),
        (2, OfferAnswer::StoredAlready),
        (3, OfferAnswer::Declined),
        (4, OfferAnswer::TooLong),
        (0, OfferAnswer::Noted),
        (5, OfferAnswer::Noted),
    ] {
        assert_eq!(OfferAnswer::read(&[value, 9]), Some(answer));
    }
    assert_eq!(OfferAnswer::read(&[]), None);
    for (value, expected) in [
        (1, ObjectResult::Stored),
        (2, ObjectResult::Mismatch),
        (3, ObjectResult::Abandoned),
        (0, ObjectResult::Abandoned),
        (4, ObjectResult::Abandoned),
    ] {
        let mut message = hex(RESULT_REQUEST);
        *message.last_mut().unwrap() = value;
        let mut source = bench();
        let request = given(&mut source, &message);
        let Some(ObjectRequest::Result { result, .. }) = source.protocols.object_request(request) else {
            panic!("no result");
        };
        assert_eq!(result, expected);
    }
}

#[test]
fn each_answer_to_an_offer_is_sent_and_only_a_noted_one_has_a_result() {
    for answer in OfferAnswer::ALL {
        let mut recipient = bench();
        let request = given(&mut recipient, &hex(OFFER_REQUEST));
        let noted = recipient.protocols.answer_object_offer(&mut recipient.device, NOW, request, answer).unwrap();
        assert_eq!(noted.is_some(), answer == OfferAnswer::Noted);
        let mut response = hex(OFFER_RESPONSE);
        *response.last_mut().unwrap() = answer.value();
        assert_eq!(recipient.sent(), [response]);
    }
}

#[test]
fn an_offer_without_an_answer_is_declined() {
    let mut recipient = bench();
    let request = given(&mut recipient, &hex(OFFER_REQUEST));
    // An event of the logical device leaves the application its time.
    recipient.peer(SECOND).boot_count += 1;
    let _ = recipient.event(cpb::device::events::Event::PeerSessionStarted { device: device(SECOND) });
    assert!(recipient.protocols.object_request(request).is_some());
    assert_eq!(recipient.sent(), Vec::<Vec<u8>>::new());
    recipient.protocols.advance(&mut recipient.device, NOW);
    let mut declined = hex(OFFER_RESPONSE);
    *declined.last_mut().unwrap() = OfferAnswer::Declined.value();
    assert_eq!(recipient.sent(), [declined]);
    let late = recipient.protocols.answer_object_offer(&mut recipient.device, NOW, request, OfferAnswer::Noted);
    assert_eq!(late, Err(Refusal::NotHeld));
}

#[test]
fn only_an_offer_that_was_polled_is_declined() {
    let mut device = bench();
    device.message(FIRST, TRANSFER, OBJECT_TRANSFER, &hex(OFFER_REQUEST));
    device.protocols.advance(&mut device.device, NOW);
    let offered = polled(&mut device);
    assert!(device.protocols.object_request(offered).is_some());
    let mut device = bench();
    let read = given(&mut device, &hex(READ_REQUEST));
    device.protocols.advance(&mut device.device, NOW);
    assert!(device.protocols.object_request(read).is_some());
}

#[test]
fn a_function_takes_only_its_own_request() {
    let (object_length, answer) = (offer().object_length, OfferAnswer::Noted);
    for message in [OFFER_REQUEST, READ_REQUEST, RESULT_REQUEST] {
        let mut bench = bench();
        let request = given(&mut bench, &hex(message));
        let (protocols, core) = (&mut bench.protocols, &mut bench.device);
        if message != OFFER_REQUEST {
            assert_eq!(protocols.answer_object_offer(core, NOW, request, answer), Err(Refusal::NotHeld));
        }
        if message != READ_REQUEST {
            let sent = protocols.send_object_range(core, NOW, request, object_length, CONTENT);
            assert_eq!(sent, Err(Refusal::NotHeld));
        }
        if message != RESULT_REQUEST {
            assert_eq!(protocols.take_object_result(core, NOW, request), Err(Refusal::NotHeld));
        }
        assert_eq!(protocols.send_response(core, NOW, request, b""), Err(Refusal::UnknownProtocol));
        assert!(protocols.object_request(request).is_some());
        assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    }
    let mut bench = bench();
    bench.message(FIRST, TRANSFER, LOCK, &request(OFFER_EXCHANGE, BOOT, 1, &body_of(OFFER_REQUEST)));
    let Some(Seen::Request { request: of_lock, .. }) = bench.seen().pop() else { panic!("no request") };
    assert_eq!(bench.protocols.object_request(of_lock), None);
}

#[test]
fn messages_are_sent_only_with_the_functions_of_the_protocol() {
    let mut bench = requester(OFFER_EXCHANGE);
    let (protocols, core, peer) = (&mut bench.protocols, &mut bench.device, device(FIRST));
    let unknown = Err(Refusal::UnknownProtocol);
    let body = body_of(OFFER_REQUEST);
    assert_eq!(protocols.send_request(core, NOW, &peer, OBJECT_TRANSFER, 1, &body), unknown);
    assert_eq!(protocols.send_notification(core, NOW, &peer, OBJECT_TRANSFER, &body), unknown);
    assert!(protocols.open_transfer(core, NOW, &peer, 1, OBJECT_TRANSFER).is_err());
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_kept_request_is_resumed_if_it_follows_the_specification() {
    let mut bench = requester(OFFER_EXCHANGE);
    let (protocols, core, peer) = (&mut bench.protocols, &mut bench.device, device(FIRST));
    let mut kept = hex(READ_REQUEST);
    // Of an earlier session.
    kept[1..5].copy_from_slice(&1_u32.to_be_bytes());
    let mut malformed = kept.clone();
    malformed.truncate(kept.len() - 1);
    assert_eq!(protocols.resume_request(core, NOW, &peer, OBJECT_TRANSFER, &malformed), Err(Refusal::InvalidArgument));
    assert!(protocols.resume_request(core, NOW, &peer, OBJECT_TRANSFER, &kept).is_ok());
}

#[test]
fn an_offer_that_cannot_be_written_is_refused() {
    let mut bench = requester(OFFER_EXCHANGE);
    let (protocols, core, peer) = (&mut bench.protocols, &mut bench.device, device(FIRST));
    let long = "n".repeat(MAX_OBJECT_TEXT_LENGTH + 1);
    let short_hash = ObjectHash::new(&[1; HASH - 1]).unwrap();
    for (wrong, refusal) in [
        (ObjectOffer { name: &long, ..offer() }, Refusal::TooLong),
        (ObjectOffer { media_type: &long, ..offer() }, Refusal::TooLong),
        (ObjectOffer { media_type: "text/\u{e9}", ..offer() }, Refusal::InvalidArgument),
        (ObjectOffer { object: short_hash, ..offer() }, Refusal::InvalidArgument),
        (ObjectOffer { object: ObjectHash::default(), ..offer() }, Refusal::InvalidArgument),
    ] {
        assert_eq!(protocols.send_object_offer(core, NOW, &peer, &wrong), Err(refusal));
    }
    let longest = &long[1..];
    let sent =
        protocols.send_object_offer(core, NOW, &peer, &ObjectOffer { name: longest, media_type: longest, ..offer() });
    assert!(sent.is_ok());
    let sent = bench.sent().pop().unwrap();
    assert_eq!(refused_request(&sent[REQUEST_HEADER_LENGTH..], HASH), None);
}

#[test]
fn a_definition_follows_the_specification() {
    let limits = limits();
    for answers in [false, true] {
        for longest_response in 1..=limits.longest_message_taken {
            assert!(ProtocolDefinition::object_transfer(answers, longest_response).is_valid(&limits));
        }
    }
    let changed = |change: &dyn Fn(&mut RequestResponse<'static>)| {
        let Form::RequestResponse(mut form) = ProtocolDefinition::object_transfer(true, 1).form else {
            panic!("the form")
        };
        change(&mut form);
        let form = Form::RequestResponse(form);
        ProtocolDefinition { number: OBJECT_TRANSFER, private_name: "", form }.is_valid(&limits)
    };
    assert!(changed(&|_| {}));
    assert!(!changed(&|form| form.longest_request = 2));
    assert!(!changed(&|form| form.notifications = Notifications::OnceEach { longest: 1 }));
    assert!(!changed(&|form| form.modes = RequestModes::All(RequestMode::AtMostOnce)));
    let other = Form::Other { longest_transfer: 1 };
    assert!(!ProtocolDefinition { number: OBJECT_TRANSFER, private_name: "", form: other }.is_valid(&limits));
}

/// The devices of the group with a phone that reads in ranges of three packets.
fn network() -> Network {
    let mut network = Network::new();
    for (device, longest_response) in [(LAMP, 1), (PHONE, limits().longest_message_taken)] {
        let (core, protocols, _) = network.at(device);
        protocols.define_protocol(core, ProtocolDefinition::object_transfer(true, longest_response)).unwrap();
    }
    network
}

fn request_at(network: &mut Network, device: usize) -> RequestHandle {
    match network.devices[device].seen().as_slice() {
        [Seen::Request { request, .. }] => *request,
        other => panic!("one request expected: {other:?}"),
    }
}

/// The phone asks for a range, and the lamp gives it.
fn give_range(network: &mut Network, reading: &mut ObjectReading, object: &[u8], length: u32) {
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    reading.ask(protocols, core, now, &lamp, length).unwrap();
    network.run();
    let request = request_at(network, LAMP);
    let (core, protocols, now) = network.at(LAMP);
    let Some(ObjectRequest::Read { offset, .. }) = protocols.object_request(request) else { panic!("no read") };
    let object_length = u64::try_from(object.len()).unwrap();
    let from = &object[usize::try_from(offset).unwrap()..];
    protocols.send_object_range(core, now, request, object_length, from).unwrap();
    network.run();
}

#[test]
fn an_object_goes_from_one_device_to_another() {
    let mut network = network();
    let object: Vec<u8> = (0..=250).cycle().take(8000).collect();
    let (lamp, phone) = (network.reference(LAMP), network.reference(PHONE));
    let offered = ObjectOffer { object: hash_of(&object), object_length: 8000, name: "", media_type: "" };
    let (core, protocols, now) = network.at(LAMP);
    protocols.send_object_offer(core, now, &phone, &offered).unwrap();
    network.run();
    let request = request_at(&mut network, PHONE);
    let (core, protocols, now) = network.at(PHONE);
    assert_eq!(protocols.object_request(request), Some(ObjectRequest::Offer(offered)));
    let noted = protocols.answer_object_offer(core, now, request, OfferAnswer::Noted).unwrap().unwrap();
    assert_eq!(noted.source(), &lamp);
    let mut reading =
        ObjectReading::new(core, *noted.object(), offered.object_length, Some(offered.object_length)).unwrap();
    network.run();
    network.devices[LAMP].seen();

    let mut stored = Vec::new();
    loop {
        give_range(&mut network, &mut reading, &object, object_range_length(3));
        let (_, protocols, _) = network.at(PHONE);
        let Some(ProtocolEvent::ExchangeEnded { exchange, outcome, .. }) = protocols.poll_event() else {
            panic!("no outcome");
        };
        match reading.take(exchange, &outcome) {
            ReadingStep::Part { offset, data } => {
                assert_eq!(offset, u64::try_from(stored.len()).unwrap());
                stored.extend_from_slice(data);
            }
            ReadingStep::Whole { data, .. } => {
                stored.extend_from_slice(data);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(stored, object);

    let (core, protocols, now) = network.at(PHONE);
    protocols.send_object_result(core, now, &noted, ObjectResult::Stored).unwrap();
    network.run();
    let request = request_at(&mut network, LAMP);
    let (core, protocols, now) = network.at(LAMP);
    let taken = protocols.take_object_result(core, now, request);
    assert_eq!(taken, Ok((offered.object, ObjectResult::Stored)));
    network.run();
    assert!(matches!(network.devices[PHONE].seen().as_slice(), [Seen::Response { body, .. }] if body.is_empty()));
    assert!(network.devices.iter_mut().all(|device| device.causes().is_empty()));
}

#[test]
fn a_range_of_several_packets_that_does_not_follow_is_not_understood() {
    let mut network = network();
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let mut reading = ObjectReading::new(core, hash_of(CONTENT), u64::MAX, None).unwrap();
    let asked = reading.ask(protocols, core, now, &lamp, object_range_length(3)).unwrap();
    network.run();
    let request = request_at(&mut network, LAMP);
    // The lamp states a length that is shorter than its data.
    let wrong = [1_u64.to_be_bytes().as_slice(), &[0; 2000]].concat();
    let (core, protocols, now) = network.at(LAMP);
    protocols.respond(now, request, &wrong).unwrap();
    protocols.advance(core, now);
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [Seen::NotUnderstood { exchange: asked }]);
}

#[test]
fn no_bytes_stop_the_readers() {
    let references: [KeyReference; 2] = [device(FIRST), KeyReference::NONE];
    for first in 0..=u8::MAX {
        for length in 0..64 {
            let body: Vec<u8> = core::iter::once(first).chain(core::iter::repeat_n(first, length)).collect();
            for reference in &references {
                let hash_length = reference.as_bytes().len();
                let _ = refused_request(&body, hash_length);
                let _ = follows_request(&body, &body, hash_length);
            }
        }
    }
}
