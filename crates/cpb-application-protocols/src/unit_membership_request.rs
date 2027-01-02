// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Membership Request: the examples of `membership-request.md` Appendix A byte for byte, what a requester
//! sends and understands, and how a device that is not the host answers (3, 4.4).

use cpb::codec::CipherSuite;
use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::membership_request::{follows_request, refused_request};
use crate::unit_object_transfer::requester;
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

/// The code of the new device of Appendix A.1.
pub(crate) const DEVICE_CODE: &str = "01 00 0d 00000040
    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// The short code of Appendix A.2.
pub(crate) const SHORT_CODE: &[u8] = b"31415926";
pub(crate) const CONVEY_EXCHANGE: u32 = 60;
pub(crate) const SHORT_EXCHANGE: u32 = 61;
pub(crate) const STATE_EXCHANGE: u32 = 62;
pub(crate) const LEAVE_EXCHANGE: u32 = 64;
pub(crate) const CONVEY_RESPONSE: &str = "02 00000007 0000003c";
pub(crate) const SHORT_REQUEST: &str = "01 00000007 0000003d 00000003 00000001 01 02 3331343135393236";
/// The error `busy`.
pub(crate) const SHORT_ERROR: &str = "03 00000007 0000003d 0005";
pub(crate) const STATE_REQUEST: &str = "01 00000007 0000003e 00000003 00000001 03 00000007 0000003c";
pub(crate) const STATE_RESPONSE: &str = "02 00000007 0000003e 02";
pub(crate) const LEAVE_REQUEST: &str = "01 00000007 00000040 00000003 00000001 04";
pub(crate) const LEAVE_RESPONSE: &str = "02 00000007 00000040";

/// The data packets of an issued code in the cipher suites with long signatures.
const LONG_CODE: u32 = 3;
const TRANSFER: u32 = 1;
const ISSUE: u8 = 2;
const UNKNOWN_OPERATION: u8 = 5;

pub(crate) fn convey_request() -> Vec<u8> {
    hex(&format!("01 00000007 0000003c 00000003 00000001 01 01 {DEVICE_CODE}"))
}

/// The other device that is the host.
fn host() -> KeyReference {
    device(FIRST)
}

/// A device whose next exchange has the number `exchange`, in a group whose host is the first other device.
fn member(exchange: u32) -> Bench {
    let mut bench = requester(exchange);
    let definition = ProtocolDefinition::membership_request(LONG_CODE);
    bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    bench.peer(FIRST).link.is_host = true;
    bench.device.calls.clear();
    bench
}

/// The other end answers.
fn answered(bench: &mut Bench, message: &[u8]) -> Vec<Seen> {
    bench.message(FIRST, TRANSFER, MEMBERSHIP_REQUEST, message);
    bench.seen()
}

fn response(exchange: ExchangeId, body: &[u8]) -> Seen {
    Seen::Response { exchange, body: body.to_vec() }
}

#[test]
fn a_device_code_is_conveyed_as_in_the_example() {
    let mut bench = member(CONVEY_EXCHANGE);
    let exchange = bench.protocols.send_device_code(&mut bench.device, NOW, &device(FIRST), &hex(DEVICE_CODE)).unwrap();
    assert_eq!(exchange, exchange_of_peer(CONVEY_EXCHANGE));
    // This request an application can keep and go on with after a restart.
    assert_eq!(bench.protocols.request_message(exchange), Some(convey_request().as_slice()));
    assert_eq!(bench.sent(), [convey_request()]);
    assert_eq!(answered(&mut bench, &hex(CONVEY_RESPONSE)), [response(exchange, &[])]);
}

#[test]
fn a_short_code_is_conveyed_as_in_the_example() {
    let mut bench = member(SHORT_EXCHANGE);
    let exchange = bench.protocols.send_short_code(&mut bench.device, NOW, &device(FIRST), SHORT_CODE).unwrap();
    assert_eq!(bench.sent(), [hex(SHORT_REQUEST)]);
    let busy =
        Seen::Error { exchange, code: ErrorCode::BUSY, execution: Execution::NotExecuted, diagnostic: String::new() };
    assert_eq!(answered(&mut bench, &hex(SHORT_ERROR)), [busy]);
}

#[test]
fn a_code_state_is_asked_as_in_the_example() {
    let mut bench = member(STATE_EXCHANGE);
    let code = exchange_of_peer(CONVEY_EXCHANGE);
    let exchange = bench.protocols.request_code_state(&mut bench.device, NOW, &device(FIRST), code).unwrap();
    assert_eq!(bench.sent(), [hex(STATE_REQUEST)]);
    let body = [CodeState::AwaitingDecision.value()];
    assert_eq!(answered(&mut bench, &hex(STATE_RESPONSE)), [response(exchange, &body)]);
}

#[test]
fn a_device_leaves_as_in_the_example() {
    let mut bench = member(LEAVE_EXCHANGE);
    let exchange = bench.protocols.send_leave(&mut bench.device, NOW, &device(FIRST)).unwrap();
    assert_eq!(bench.sent(), [hex(LEAVE_REQUEST)]);
    assert_eq!(answered(&mut bench, &hex(LEAVE_RESPONSE)), [response(exchange, &[])]);
}

#[test]
fn a_code_is_asked_for_with_the_longest_response() {
    let mut bench = member(CONVEY_EXCHANGE);
    let exchange = bench.protocols.request_code(&mut bench.device, NOW, &device(FIRST)).unwrap();
    assert_eq!(bench.sent(), [request(CONVEY_EXCHANGE, BOOT, LONG_CODE, &[ISSUE])]);
    let code = issued_code(READ, ISSUED_CODE_LENGTH);
    let message = written(|place| message::write_response(place, exchange, &code));
    assert_eq!(answered(&mut bench, &message), [response(exchange, &code)]);
}

/// Every function that sends a request.
fn send_each(bench: &mut Bench, host: u8) -> [Result<ExchangeId, Refusal>; 5] {
    let host = device(host);
    let Bench { device, protocols } = bench;
    [
        protocols.send_device_code(device, NOW, &host, &hex(DEVICE_CODE)),
        protocols.send_short_code(device, NOW, &host, SHORT_CODE),
        protocols.request_code(device, NOW, &host),
        protocols.request_code_state(device, NOW, &host, exchange_of_peer(CONVEY_EXCHANGE)),
        protocols.send_leave(device, NOW, &host),
    ]
}

#[test]
fn only_the_host_gets_a_request() {
    let mut bench = member(CONVEY_EXCHANGE);
    assert_eq!(send_each(&mut bench, SECOND), [Err(Refusal::NotHost); 5]);
    let absent = THIRD.checked_add(1).unwrap();
    assert_eq!(send_each(&mut bench, absent), [Err(Refusal::NoPeerSession); 5]);
    assert_eq!(bench.device.calls, []);
    bench.device.group.cipher_suite = None;
    assert_eq!(send_each(&mut bench, FIRST)[0], Err(Refusal::NotHost));
    assert_eq!(send_each(&mut bench, FIRST)[1], Err(Refusal::NotHost));
}

#[test]
fn what_is_no_code_is_not_sent() {
    let mut bench = member(CONVEY_EXCHANGE);
    let Bench { device, protocols } = &mut bench;
    let host = host();
    let code = hex(DEVICE_CODE);
    for length in 0..code.len() {
        let refused = protocols.send_device_code(device, NOW, &host, &code[..length]);
        assert_eq!(refused, Err(Refusal::InvalidArgument), "{length}");
    }
    for digits in [&b"3141592"[..], b"314159265", b"3141592a", b""] {
        assert_eq!(protocols.send_short_code(device, NOW, &host, digits), Err(Refusal::InvalidArgument));
    }
    device.group.cipher_suite = Some(CipherSuite::Sm2Sm4GcmSm3);
    let refused = protocols.send_short_code(device, NOW, &host, SHORT_CODE);
    assert_eq!(refused, Err(Refusal::LogicalDevice(Status::NotInSuite)));
    assert_eq!(device.calls, []);
}

/// Numbers of eight and of eleven digits that are no short code, and the nearest ones that are (format 8.6).
pub(crate) const NO_SHORT_CODES: [&[u8]; 4] = [b"00000000", b"99999999", b"12345678", b"87654321"];
pub(crate) const UNUSUAL_SHORT_CODES: [&[u8]; 4] = [b"00000001", b"99999998", b"01234567", b"23456789"];
const NO_LONG_SHORT_CODES: [&[u8]; 4] = [b"00000000000", b"99999999999", b"12345678901", b"10987654321"];
const UNUSUAL_LONG_SHORT_CODES: [&[u8]; 4] = [b"00000000001", b"99999999998", b"00012345678", b"01234567890"];

#[test]
fn a_number_that_is_no_short_code_is_not_sent() {
    let in_the_suite_with_sespake = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
    let cases = [
        (CipherSuite::P256ChaCha20Poly1305Sha256, NO_SHORT_CODES, UNUSUAL_SHORT_CODES),
        (in_the_suite_with_sespake, NO_LONG_SHORT_CODES, UNUSUAL_LONG_SHORT_CODES),
    ];
    for (suite, none, unusual) in cases {
        for (digits, is_code) in
            none.map(|digits| (digits, false)).into_iter().chain(unusual.map(|digits| (digits, true)))
        {
            let mut bench = member(CONVEY_EXCHANGE);
            bench.device.group.cipher_suite = Some(suite);
            let sent = bench.protocols.send_short_code(&mut bench.device, NOW, &device(FIRST), digits);
            let number = digits.escape_ascii();
            assert_eq!(sent.err(), (!is_code).then_some(Refusal::InvalidArgument), "{number}");
            assert_eq!(bench.sent().len(), usize::from(is_code), "{number}");
        }
    }
}

/// Whether the digits of the example lie anywhere in the memory of the requests.
fn holds_digits(bench: &Bench) -> bool {
    bench.protocols.tables.requests.windows(SHORT_CODE.len()).any(|bytes| bytes == SHORT_CODE)
}

#[test]
fn the_digits_are_erased_with_the_outcome_and_never_given_out() {
    let convey = |bench: &mut Bench| {
        let exchange = bench.protocols.send_short_code(&mut bench.device, NOW, &device(FIRST), SHORT_CODE).unwrap();
        assert!(holds_digits(bench));
        assert_eq!(bench.protocols.request_message(exchange), None);
        exchange
    };
    // The error, a response, and an answer that is not understood; none of them has been polled.
    for answer in [SHORT_ERROR, "02 00000007 0000003d", "02 00000007 0000003d 01"] {
        let mut bench = member(SHORT_EXCHANGE);
        convey(&mut bench);
        bench.message(FIRST, TRANSFER, MEMBERSHIP_REQUEST, &hex(answer));
        assert!(!holds_digits(&bench), "{answer}");
        assert_eq!(bench.seen().len(), 1);
    }
    let mut bench = member(SHORT_EXCHANGE);
    let exchange = convey(&mut bench);
    // Another copy is the same request.
    assert_eq!(bench.protocols.repeat_request(&mut bench.device, NOW, exchange), Ok(2));
    assert_eq!(bench.sent(), [hex(SHORT_REQUEST), hex(SHORT_REQUEST)]);
    bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
    assert!(!holds_digits(&bench));
}

#[test]
fn a_diagnostic_stays_when_the_request_is_erased() {
    let mut bench = member(SHORT_EXCHANGE);
    bench.protocols.send_short_code(&mut bench.device, NOW, &device(FIRST), SHORT_CODE).unwrap();
    let cause = LogCause::CodeUndecided;
    bench.message(FIRST, TRANSFER, MEMBERSHIP_REQUEST, &error(SHORT_EXCHANGE, ErrorCode::BUSY, Some(cause)));
    assert!(matches!(bench.seen().as_slice(),
        [Seen::Error { diagnostic, .. }] if diagnostic == cause.text()));
}

#[test]
fn only_a_request_without_digits_is_resumed() {
    const LATER: u32 = PEER_BOOT + 1;
    let resumed = |message: &[u8]| {
        let mut bench = member(CONVEY_EXCHANGE);
        bench.device.state.boot_count = LATER;
        let Bench { device, protocols } = &mut bench;
        let host = host();
        protocols.resume_request(device, NOW, &host, MEMBERSHIP_REQUEST, message)
    };
    assert_eq!(resumed(&convey_request()), Ok(exchange_of_peer(CONVEY_EXCHANGE)));
    assert_eq!(resumed(&hex(LEAVE_REQUEST)), Ok(exchange_of_peer(LEAVE_EXCHANGE)));
    assert_eq!(resumed(&hex(SHORT_REQUEST)), Err(Refusal::InvalidArgument));
    let malformed = request(CONVEY_EXCHANGE, BOOT, 1, &[UNKNOWN_OPERATION]);
    assert_eq!(resumed(&malformed), Err(Refusal::InvalidArgument));
}

#[test]
fn a_response_follows_its_request() {
    let code = issued_code(READ, ISSUED_CODE_LENGTH);
    let convey = [1, 1];
    let (state, leave) = ([3], [4]);
    let cases: [(&[u8], &[u8], bool); 12] = [
        (&convey, &[], true),
        (&convey, &[1], false),
        (&leave, &[], true),
        (&leave, &[1], false),
        (&state, &[], false),
        (&state, &[1], true),
        // A later version may add fields behind the state (7).
        (&state, &[1, 1], true),
        (&[ISSUE], &[], false),
        (&[ISSUE], &code, true),
        (&[ISSUE], &code[..code.len() - 1], false),
        // The code of a new device is no answer.
        (&[ISSUE], &hex(DEVICE_CODE), false),
        (&[], &[1], false),
    ];
    for (request, body, follows) in cases {
        assert_eq!(follows_request(request, body), follows, "{request:?} {body:?}");
    }
}

#[test]
fn every_state_is_read_and_another_is_unknown() {
    for (state, value) in CodeState::ALL.into_iter().zip(1..) {
        assert_eq!(state.value(), value);
        assert_eq!(CodeState::read(&[value, READ]), Some(state));
    }
    for value in [0, 9, u8::MAX] {
        assert_eq!(CodeState::read(&[value]), Some(CodeState::Unknown));
    }
    assert_eq!(CodeState::read(&[]), None);
}

#[test]
fn a_request_that_does_not_follow_the_specification_is_refused() {
    let suite = CipherSuite::P256ChaCha20Poly1305Sha256;
    let gost = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
    let sm = CipherSuite::Sm2Sm4GcmSm3;
    let body_of = |message: &[u8]| message[REQUEST_HEADER_LENGTH..].to_vec();
    let refusal = |body: &[u8], suite| refused_request(body, Some(suite), true).map(|(code, _)| code);
    let (malformed, not_supported) = (Some(ErrorCode::MALFORMED_REQUEST), Some(ErrorCode::NOT_SUPPORTED));
    for message in [&convey_request(), &hex(SHORT_REQUEST), &hex(STATE_REQUEST), &hex(LEAVE_REQUEST)] {
        assert_eq!(refusal(&body_of(message), suite), None);
    }
    // Bytes behind the fields, which a later version may add (3), are skipped.
    for mut body in [vec![ISSUE], body_of(&hex(STATE_REQUEST)), body_of(&hex(LEAVE_REQUEST))] {
        body.push(READ);
        assert_eq!(refusal(&body, suite), None);
    }
    let convey = body_of(&convey_request());
    let (without_form, without_code) = (1, 2);
    for length in without_code..convey.len() {
        assert_eq!(refusal(&convey[..length], suite), malformed, "{length}");
    }
    // An operation or a form that is left out is none that the host knows (3.5).
    for length in 0..=without_form {
        assert_eq!(refusal(&convey[..length], suite), not_supported, "{length}");
    }
    let short = |digits: &[u8]| [&[1, 2], digits].concat();
    let cases: [(Vec<u8>, CipherSuite, Option<ErrorCode>); 12] = [
        (vec![0], suite, not_supported),
        (vec![UNKNOWN_OPERATION], suite, not_supported),
        (vec![1, 0], suite, not_supported),
        (vec![1, 3], suite, not_supported),
        (vec![3, 0, 0, 0, 7, 0, 0, 0], suite, malformed),
        (short(b"3141592"), suite, malformed),
        (short(b"3141592x"), suite, malformed),
        (short(b"00000000"), suite, malformed),
        (short(b"12345678901"), gost, malformed),
        (short(b"31415926535"), gost, None),
        (short(SHORT_CODE), gost, malformed),
        (short(SHORT_CODE), sm, not_supported),
    ];
    for (body, suite, expected) in cases {
        assert_eq!(refusal(&body, suite), expected, "{body:?} {suite:?}");
    }
    // Another major version, or the code of a host, is no code of a new device.
    for (place, value) in [(2, 2), (4, 0x0B)] {
        let mut other = convey.clone();
        other[place] = value;
        assert_eq!(refusal(&other, suite), malformed);
    }
}

/// A group member that is not the host.
fn answering(limits: Limits) -> Bench {
    let mut bench = Bench::new(limits);
    let definition = ProtocolDefinition::membership_request(1);
    bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    bench.device.calls.clear();
    bench
}

#[test]
fn a_device_that_is_not_the_host_supports_no_request() {
    let places = Limits { max_outgoing_messages: 9, max_request_records: 9, ..limits() };
    let mut bench = answering(places);
    let requests = [
        convey_request(),
        hex(SHORT_REQUEST),
        hex(STATE_REQUEST),
        request(READ_BY_ALL, BOOT, 1, &[ISSUE]),
        hex(LEAVE_REQUEST),
        request(UNKNOWN_BY_ALL, BOOT, 1, &[UNKNOWN_OPERATION]),
        // It does not read the body, so one that is empty or ends early makes no difference.
        request(EMPTY, BOOT, 1, &[]),
        request(WITHOUT_FORM, BOOT, 1, &[1]),
        request(WITHOUT_CODE, BOOT, 1, &[3]),
    ];
    for (message, transfer) in requests.iter().zip(1..) {
        bench.message(FIRST, transfer, MEMBERSHIP_REQUEST, message);
    }
    // The application learns nothing of them.
    assert_eq!(bench.seen(), []);
    bench.protocols.advance(&mut bench.device, NOW);
    let refused = [CONVEY_EXCHANGE, SHORT_EXCHANGE, STATE_EXCHANGE, READ_BY_ALL, LEAVE_EXCHANGE, UNKNOWN_BY_ALL]
        .into_iter()
        .chain([EMPTY, WITHOUT_FORM, WITHOUT_CODE])
        .map(|exchange| error(exchange, ErrorCode::NOT_SUPPORTED, Some(LogCause::NotHost)));
    assert_eq!(bench.sent(), refused.collect::<Vec<_>>());
    assert_eq!(bench.causes(), [LogCause::NotHost; 9]);
}

#[test]
fn the_host_does_not_support_a_request_without_an_operation() {
    let mut bench = answering(limits());
    bench.device.group.is_host = true;
    let cause = LogCause::OperationNotSupported;
    // It is of the mode at most once, so another copy gets the same answer.
    for transfer in [1, 2] {
        bench.message(FIRST, transfer, MEMBERSHIP_REQUEST, &request(EMPTY, BOOT, 1, &[]));
        bench.protocols.advance(&mut bench.device, NOW);
        assert_eq!(bench.sent(), [error(EMPTY, ErrorCode::NOT_SUPPORTED, Some(cause))]);
    }
    assert_eq!(bench.causes(), [cause]);
    assert_eq!(bench.seen(), []);
}

const READ_BY_ALL: u32 = 70;
const UNKNOWN_BY_ALL: u32 = 71;
const EMPTY: u32 = 72;
const WITHOUT_FORM: u32 = 73;
const WITHOUT_CODE: u32 = 74;

#[test]
fn only_the_host_needs_a_place_for_a_request() {
    // No protocol with other messages is defined here.
    let limits = Limits { max_incoming_messages: 0, ..limits() };
    for (is_host, code, cause) in
        [(false, ErrorCode::NOT_SUPPORTED, LogCause::NotHost), (true, ErrorCode::BUSY, LogCause::NoRoomForRequest)]
    {
        let mut device = Bench::new(unit_support::limits()).device;
        device.state.boot_count = BOOT - 1;
        let mut protocols = protocols_with(limits, &device);
        protocols.define_protocol(&mut device, ProtocolDefinition::membership_request(1)).unwrap();
        device.state.boot_count = BOOT;
        device.group.is_host = is_host;
        device.calls.clear();
        let mut bench = Bench { device, protocols };
        bench.message(FIRST, TRANSFER, MEMBERSHIP_REQUEST, &hex(SHORT_REQUEST));
        bench.protocols.advance(&mut bench.device, NOW);
        assert_eq!(bench.sent(), [error(SHORT_EXCHANGE, code, Some(cause))]);
        // It is of the mode at most once: another copy gets the same answer, also from a device that has
        // become the host since.
        bench.device.group.is_host = true;
        bench.message(FIRST, TRANSFER + 1, MEMBERSHIP_REQUEST, &hex(SHORT_REQUEST));
        bench.protocols.advance(&mut bench.device, NOW);
        assert_eq!(bench.sent(), [error(SHORT_EXCHANGE, code, Some(cause))]);
        assert_eq!(bench.causes(), [cause]);
    }
}

#[test]
fn messages_are_sent_only_with_the_functions_of_the_protocol() {
    let mut bench = member(CONVEY_EXCHANGE);
    let Bench { device, protocols } = &mut bench;
    let host = host();
    let refused = protocols.send_request(device, NOW, &host, MEMBERSHIP_REQUEST, 1, &[4]);
    assert_eq!(refused, Err(Refusal::UnknownProtocol));
    device.group.is_host = true;
    bench.message(SECOND, TRANSFER, MEMBERSHIP_REQUEST, &request(READ_BY_ALL, PEER_BOOT, 1, &[4]));
    let [Seen::Request { request, mode: RequestMode::Idempotent, .. }] = bench.seen()[..] else {
        panic!("one request expected")
    };
    let Bench { device, protocols } = &mut bench;
    assert_eq!(protocols.send_response(device, NOW, request, &[]), Err(Refusal::UnknownProtocol));
    // A host may leave requests out (1), and answers them so without a MembershipHost.
    protocols.send_error(device, NOW, request, ErrorCode::NOT_SUPPORTED, "left out").unwrap();
}

#[test]
fn a_definition_follows_the_specification() {
    let defined = |change: &dyn Fn(&mut RequestResponse<'static>)| {
        let mut bench = Bench::new(limits());
        let mut definition = ProtocolDefinition::membership_request(1);
        if let Form::RequestResponse(form) = &mut definition.form {
            change(form);
        }
        bench.protocols.define_protocol(&mut bench.device, definition)
    };
    let invalid = Err(Refusal::InvalidDefinition);
    assert_eq!(defined(&|_| {}), Ok(()));
    assert_eq!(defined(&|form| form.longest_response = 0), Ok(()));
    assert_eq!(defined(&|form| form.longest_response = 4), invalid);
    // Every device answers, one that is not the host too.
    assert_eq!(defined(&|form| form.longest_request = 0), invalid);
    assert_eq!(defined(&|form| form.longest_request = 2), invalid);
    assert_eq!(defined(&|form| form.notifications = Notifications::Every { longest: 1 }), invalid);
    assert_eq!(defined(&|form| form.modes = RequestModes::All(RequestMode::Idempotent)), invalid);
    let mut bench = Bench::new(limits());
    let other = ProtocolDefinition { form: Form::Other { longest_transfer: 1 }, ..ProtocolDefinition::echo(true) };
    let other = ProtocolDefinition { number: MEMBERSHIP_REQUEST, ..other };
    assert_eq!(bench.protocols.define_protocol(&mut bench.device, other), invalid);
}

#[test]
fn the_receive_limit_is_that_of_the_role() {
    for (longest_response, limit) in [(0, 1), (1, 1), (LONG_CODE, LONG_CODE)] {
        let mut bench = Bench::new(limits());
        let definition = ProtocolDefinition::membership_request(longest_response);
        bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
        assert_eq!(bench.device.calls, [Call::Limit { protocol: MEMBERSHIP_REQUEST, length: limit }]);
    }
}
