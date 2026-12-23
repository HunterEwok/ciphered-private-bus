// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The bytes of the messages: the examples of `application-protocols.md` Appendix A, and every other
//! input without a panic.

use crate::message::*;

const REQUESTER: u32 = 7;
const RESPONDER: u32 = 3;

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(char::is_ascii_hexdigit).collect();
    let pairs = digits.as_bytes().chunks(2).map(|pair| str::from_utf8(pair).unwrap());
    pairs.map(|pair| u8::from_str_radix(pair, 16).unwrap()).collect()
}

fn exchange(exchange_number: u32) -> ExchangeId {
    ExchangeId { boot_count: REQUESTER, exchange_number }
}

fn written(write: impl FnOnce(&mut [u8]) -> Option<usize>) -> Vec<u8> {
    let mut buffer = [0; 1024];
    let length = write(&mut buffer).unwrap();
    buffer[..length].to_vec()
}

#[test]
fn the_echo_messages_of_appendix_a() {
    let request = hex("01 00000007 0000002a 00000003 00000001 cafe");
    let response = hex("02 00000007 0000002a cafe");
    let data = hex("cafe");
    let header = RequestHeader { exchange: exchange(42), responder_boot_count: RESPONDER, max_response_length: 1 };
    assert_eq!((request.len(), response.len()), (19, 11));
    assert_eq!(written(|buffer| write_request(buffer, &header, &data)), request);
    assert_eq!(read_first_packet(&request), Some(FirstPacket::Request { header, body: &data }));
    assert_eq!(written(|buffer| write_response(buffer, exchange(42), &data)), response);
    assert_eq!(read_first_packet(&response), Some(FirstPacket::Response { exchange: exchange(42), body: &data }));
}

#[test]
fn the_error_message_of_appendix_a() {
    let error = hex("03 00000007 0000002e 0005");
    assert_eq!(error.len(), 11);
    assert_eq!(written(|buffer| write_error(buffer, exchange(46), ErrorCode::BUSY, "")), error);
    let read = FirstPacket::Error { exchange: exchange(46), code: ErrorCode::BUSY, diagnostic: &[] };
    assert_eq!(read_first_packet(&error), Some(read));
}

#[test]
fn a_notification_begins_as_every_message() {
    let notification = hex("04 00000007 00000001 0102");
    assert_eq!(written(|buffer| write_notification(buffer, exchange(1), &[1, 2])), notification);
    let read = FirstPacket::Notification { exchange: exchange(1), body: &[1, 2] };
    assert_eq!(read_first_packet(&notification), Some(read));
}

#[test]
fn a_message_without_its_header_or_of_an_unknown_kind_is_not_read() {
    let response = hex("02 00000007 0000002a cafe");
    for length in 0..EXCHANGE_HEADER_LENGTH {
        assert_eq!(read_first_packet(&response[..length]), None);
    }
    for kind in (0..=u8::MAX).filter(|kind| !(1..=4).contains(kind)) {
        let mut message = response.clone();
        message[0] = kind;
        assert_eq!(read_first_packet(&message), None);
    }
}

#[test]
fn a_request_or_an_error_cut_after_the_exchange_is_short() {
    let request = hex("01 00000007 0000002a 00000003 00000001");
    let error = hex("03 00000007 0000002e 0005");
    for length in EXCHANGE_HEADER_LENGTH..REQUEST_HEADER_LENGTH {
        let short = FirstPacket::ShortRequest { exchange: exchange(42) };
        assert_eq!(read_first_packet(&request[..length]), Some(short));
    }
    for length in EXCHANGE_HEADER_LENGTH..error.len() {
        assert_eq!(read_first_packet(&error[..length]), Some(FirstPacket::ShortError { exchange: exchange(46) }));
    }
}

#[test]
fn a_diagnostic_is_cut_between_characters_and_ignored_when_it_is_not_usable() {
    let long = "\u{e9}".repeat(MAX_DIAGNOSTIC_LENGTH);
    let cut = cut_diagnostic(&long);
    assert_eq!(cut.len(), MAX_DIAGNOSTIC_LENGTH - 1);
    assert!(long.starts_with(cut));
    assert_eq!(cut_diagnostic("short"), "short");
    assert_eq!(usable_diagnostic(&[b'a'; MAX_DIAGNOSTIC_LENGTH + 1]), "");
    assert_eq!(usable_diagnostic(&[0xFF]), "");
    assert_eq!(usable_diagnostic(b"cause"), "cause");
}

#[test]
fn the_packets_of_a_message_are_full_but_the_last() {
    let packets = [(0, 1), (1, 1), (1024, 1), (1025, 2), (2048, 2), (2049, 3)];
    for (length, count) in packets {
        assert_eq!(packets_of(length), count, "{length}");
    }
    assert_eq!(offset_of(0), None);
    assert_eq!(offset_of(1), Some(0));
    assert_eq!(offset_of(3), Some(2048));
}

#[test]
fn nothing_is_written_past_the_end_of_a_buffer() {
    let header = RequestHeader { exchange: exchange(1), responder_boot_count: 1, max_response_length: 1 };
    let mut buffer = [0; REQUEST_HEADER_LENGTH + 1];
    for length in 0..buffer.len() {
        assert_eq!(write_request(&mut buffer[..length], &header, &[0]), None);
    }
    assert_eq!(write_request(&mut buffer, &header, &[0]), Some(REQUEST_HEADER_LENGTH + 1));
}

#[test]
fn an_error_code_says_whether_the_request_was_executed() {
    let codes = [
        (ErrorCode::MALFORMED_REQUEST, Execution::NotExecuted),
        (ErrorCode::NOT_SUPPORTED, Execution::NotExecuted),
        (ErrorCode::NOT_ALLOWED, Execution::NotExecuted),
        (ErrorCode::REQUEST_TOO_LONG, Execution::NotExecuted),
        (ErrorCode::BUSY, Execution::NotExecuted),
        (ErrorCode::RESPONSE_TOO_LONG, Execution::PossiblyExecuted),
        (ErrorCode::EXECUTION_FAILED, Execution::PossiblyExecuted),
        (ErrorCode::RESPONSE_NOT_KEPT, Execution::Executed),
        (ErrorCode::OUTCOME_UNKNOWN, Execution::PossiblyExecuted),
        (ErrorCode::new(0), Execution::PossiblyExecuted),
        (ErrorCode::new(0x7FFF), Execution::PossiblyExecuted),
        (ErrorCode::new(0xFFFF), Execution::PossiblyExecuted),
    ];
    for (code, execution) in codes {
        assert_eq!(code.execution(), execution, "{code}");
    }
    assert!(ErrorCode::new(0x8000).is_protocol_specific() && !ErrorCode::new(0x7FFF).is_protocol_specific());
}

#[test]
fn every_error_code_has_the_name_of_the_specification() {
    let names = [
        (0x0001, "malformed_request"),
        (0x0002, "not_supported"),
        (0x0003, "not_allowed"),
        (0x0004, "request_too_long"),
        (0x0005, "busy"),
        (0x0006, "response_too_long"),
        (0x0007, "execution_failed"),
        (0x0008, "response_not_kept"),
        (0x0009, "outcome_unknown"),
        (0x7FFF, "unassigned"),
        (0x8000, "protocol-specific"),
    ];
    for (code, name) in names {
        assert_eq!(ErrorCode::new(code).name(), name);
    }
    assert_eq!(ErrorCode::BUSY.to_string(), "busy (0x0005)");
}
