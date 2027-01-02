// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The requester (`application-protocols.md` 3.3 and 3.5): when it refuses to send, and which
//! answers it takes.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::events::Event;
use cpb::device::names::StopReason;
use cpb::device::transfers::EndReason;
use cpb::status::Status;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

fn bench() -> Bench {
    Bench::new(limits())
}

fn ask_with(bench: &mut Bench, max_response_length: u32, body: &[u8]) -> Result<ExchangeId, Refusal> {
    bench.protocols.send_request(&mut bench.device, NOW, &device(FIRST), LOCK, max_response_length, body)
}

fn ask(bench: &mut Bench) -> Result<ExchangeId, Refusal> {
    ask_with(bench, 2, b"open")
}

fn response(exchange: ExchangeId, body: &[u8]) -> Vec<u8> {
    written(|buffer| message::write_response(buffer, exchange, body))
}

#[test]
fn nothing_is_sent_when_no_answer_could_come() {
    type Change = fn(&mut Bench);
    let changes: [(Change, Refusal); 10] = [
        (|bench| bench.peer(FIRST).link.may_send_to = false, Refusal::NotPermitted),
        (|bench| bench.peer(FIRST).link.may_receive_from = false, Refusal::ResponseNotPermitted),
        (|bench| bench.peer(FIRST).marks.suspended = true, Refusal::PeerSuspended),
        (|bench| bench.peer(FIRST).marks.key_revoked = true, Refusal::PeerKeyRevoked),
        (|bench| bench.peer(FIRST).marks.key_copied = true, Refusal::PeerKeyCopied),
        (|bench| bench.peer(FIRST).ready = false, Refusal::NotReady),
        (|bench| bench.device.state.suspended = true, Refusal::Suspended),
        (|bench| bench.device.peers.clear(), Refusal::NoPeerSession),
        (|bench| bench.device.open_results.push_back(Status::Capacity), Refusal::LogicalDeviceBusy),
        (|bench| bench.device.open_results.push_back(Status::GroupClosed), Refusal::LogicalDevice(Status::GroupClosed)),
    ];
    for (change, refusal) in changes {
        let mut bench = bench();
        change(&mut bench);
        assert_eq!(ask(&mut bench), Err(refusal));
        assert_eq!(bench.device.calls, []);
        assert!(!refusal.to_string().is_empty());
        // No identifier was used.
        assert_eq!(bench.protocols.last_exchange, None);
    }
}

#[test]
fn a_refusal_tells_whether_waiting_can_help() {
    let passing = [
        Refusal::NoRoom,
        Refusal::NotReady,
        Refusal::PeerSuspended,
        // Until a later group state no longer revokes the key (`api.md` A.2).
        Refusal::PeerKeyRevoked,
        Refusal::LogicalDeviceBusy,
        Refusal::LogicalDevice(Status::NumberExhausted),
    ];
    let lasting = [
        Refusal::TooLong,
        Refusal::ExchangeNumbersUsed,
        Refusal::NotPermitted,
        Refusal::PeerKeyCopied,
        Refusal::LogicalDevice(Status::GroupClosed),
    ];
    assert!(passing.into_iter().all(Refusal::may_pass));
    assert!(!lasting.into_iter().any(Refusal::may_pass));
}

#[test]
fn a_request_that_the_protocol_or_the_memory_does_not_allow_is_refused() {
    let mut bench = bench();
    assert_eq!(ask_with(&mut bench, 0, b""), Err(Refusal::InvalidArgument));
    assert_eq!(ask_with(&mut bench, 4, b""), Err(Refusal::InvalidArgument));
    let longest = bench.protocols.longest_request_body();
    assert_eq!(ask_with(&mut bench, 1, &vec![0; longest + 1]), Err(Refusal::TooLong));
    for protocol in [ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT, FILES, 0xF0FF] {
        let refused = bench.protocols.send_request(&mut bench.device, NOW, &device(FIRST), protocol, 1, b"");
        assert_eq!(refused, Err(Refusal::UnknownProtocol));
    }
    assert!(ask_with(&mut bench, 1, &vec![0; longest]).is_ok());
    ask(&mut bench).unwrap();
    ask(&mut bench).unwrap();
    assert_eq!(ask(&mut bench), Err(Refusal::NoRoom));
}

#[test]
fn the_request_has_the_boot_counts_of_both_sessions() {
    let mut bench = bench();
    let exchange = ask(&mut bench).unwrap();
    assert_eq!(exchange, ExchangeId { boot_count: BOOT, exchange_number: 0 });
    let header = message::RequestHeader { exchange, responder_boot_count: PEER_BOOT, max_response_length: 2 };
    let first = written(|buffer| message::write_request(buffer, &header, [b"open", &[]]));
    assert_eq!(bench.sent(), core::slice::from_ref(&first));
    // Every copy has the same bytes, also after both began new sessions.
    bench.peer(FIRST).boot_count += 1;
    bench.device.state.boot_count += 1;
    assert_eq!(bench.protocols.repeat_request(&mut bench.device, NOW, exchange), Ok(2));
    assert_eq!(bench.sent(), [first]);
}

#[test]
fn the_exchange_numbers_of_a_session_end() {
    let mut bench = bench();
    let last = ExchangeId { boot_count: BOOT, exchange_number: MAX_EXCHANGE_NUMBER - 1 };
    ask(&mut bench).unwrap();
    bench.protocols.last_exchange = Some(last);
    assert_eq!(ask(&mut bench).map(|exchange| exchange.exchange_number), Ok(MAX_EXCHANGE_NUMBER));
    assert_eq!(ask(&mut bench), Err(Refusal::ExchangeNumbersUsed));
    let notified = bench.protocols.send_notification(&mut bench.device, NOW, &device(FIRST), LOCK, b"");
    assert_eq!(notified, Err(Refusal::ExchangeNumbersUsed));
    bench.device.state.boot_count += 1;
    assert_eq!(ask(&mut bench), Ok(ExchangeId { boot_count: BOOT + 1, exchange_number: 0 }));
    // A session whose boot count was not stored did not begin: its numbers do not come again.
    bench.device.state.boot_count = BOOT;
    assert_eq!(ask(&mut bench), Err(Refusal::SessionBeganBefore));
}

#[test]
fn an_answer_counts_only_from_the_responder_in_the_protocol_and_exchange() {
    let mut bench = bench();
    let exchange = ask(&mut bench).unwrap();
    let answer = response(exchange, b"done");
    let other = ExchangeId { exchange_number: 1, ..exchange };
    bench.message(SECOND, 1, LOCK, &answer);
    bench.message(FIRST, 1, MIXED, &answer);
    bench.message(FIRST, 2, LOCK, &response(other, b"done"));
    assert_eq!(bench.causes(), [LogCause::NoSuchExchange; 3]);
    assert_eq!(bench.seen(), []);
    bench.message(FIRST, 3, LOCK, &answer);
    // The first answer decides.
    bench.message(FIRST, 4, LOCK, &response(exchange, b"other"));
    assert_eq!(bench.seen(), [Seen::Response { exchange, body: b"done".to_vec() }]);
    assert_eq!(bench.causes(), [LogCause::NoSuchExchange]);
}

#[test]
fn an_answer_that_breaks_the_specification_is_not_understood() {
    let exchange = ExchangeId { boot_count: BOOT, exchange_number: 0 };
    let long_error = written(|buffer| message::write_error(buffer, exchange, ErrorCode::BUSY, ""));
    // An error without its code; a transfer longer than asked for; an error that goes on in a second
    // packet; a first packet that is not full.
    let answers: [(u32, &[u8]); 4] = [
        (1, &long_error[..10]),
        (3, &response(exchange, &[0; 1015])),
        (2, &long_error),
        (2, &response(exchange, b"a")),
    ];
    for (length, message) in answers {
        let mut bench = bench();
        assert_eq!(ask(&mut bench), Ok(exchange));
        assert_eq!(bench.open(FIRST, 1, length, LOCK), Handled::Taken);
        let _ = bench.packet(FIRST, 1, 1, length == 1, message);
        if length > 1 {
            let _ = bench.packet(FIRST, 1, 2, true, b"b");
        }
        assert_eq!(bench.seen(), [Seen::NotUnderstood { exchange }], "{length}");
        assert_eq!(bench.causes(), [LogCause::ResponseNotUnderstood]);
    }
}

/// Packet 1 of `message` and the rest of it, each with its number.
fn two_packets(message: &[u8]) -> [(u32, &[u8]); 2] {
    let (first, rest) = message.split_at(message.len().min(MAX_PAYLOAD_LENGTH));
    [(1, first), (2, rest)]
}

#[test]
fn a_response_of_two_packets_is_whole_in_either_order() {
    let full = MAX_PAYLOAD_LENGTH - EXCHANGE_HEADER_LENGTH;
    for length in [full, full + 1, full + MAX_PAYLOAD_LENGTH] {
        let body: Vec<u8> = (0..=250).cycle().take(length).collect();
        for packets_turned in [false, true] {
            let mut bench = bench();
            let exchange = ask(&mut bench).unwrap();
            assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
            let message = response(exchange, &body);
            let mut packets = two_packets(&message);
            if packets_turned {
                packets.reverse();
            }
            for (number, payload) in packets {
                assert_eq!(bench.seen(), []);
                let _ = bench.packet(FIRST, 1, number, number == 2, payload);
            }
            assert_eq!(bench.seen(), [Seen::Response { exchange, body: body.clone() }], "{length} {packets_turned}");
            assert_eq!(bench.causes(), []);
        }
    }
}

#[test]
fn an_error_of_two_packets_is_not_understood_in_either_order() {
    for packets_turned in [false, true] {
        let mut bench = bench();
        let exchange = ask(&mut bench).unwrap();
        assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
        let message = written(|buffer| message::write_error(buffer, exchange, ErrorCode::BUSY, ""));
        let mut packets = [(1, message.as_slice()), (2, b"more")];
        if packets_turned {
            packets.reverse();
        }
        for (number, payload) in packets {
            let _ = bench.packet(FIRST, 1, number, number == 2, payload);
        }
        assert_eq!(bench.seen(), [Seen::NotUnderstood { exchange }], "{packets_turned}");
        assert_eq!(bench.causes(), [LogCause::ResponseNotUnderstood]);
    }
}

#[test]
fn an_error_gives_its_code_and_a_usable_diagnostic() {
    let mut bench = bench();
    let code = ErrorCode::new(0x8001);
    for (diagnostic, usable) in [(&b"why"[..], "why"), (&[b'a'; 256], ""), (&[0xFF, 0xFE], "")] {
        let exchange = ask(&mut bench).unwrap();
        let mut message = written(|buffer| message::write_error(buffer, exchange, code, ""));
        message.extend_from_slice(diagnostic);
        bench.message(FIRST, exchange.exchange_number + 1, LOCK, &message);
        let execution = Execution::PossiblyExecuted;
        assert_eq!(bench.seen(), [Seen::Error { exchange, code, execution, diagnostic: usable.to_owned() }]);
    }
}

#[test]
fn the_only_copy_of_an_old_request_was_not_executed() {
    let mut bench = bench();
    for (copies, execution) in [(1, Execution::NotExecuted), (2, Execution::PossiblyExecuted)] {
        let exchange = ask(&mut bench).unwrap();
        for _ in 1..copies {
            bench.protocols.repeat_request(&mut bench.device, NOW, exchange).unwrap();
        }
        let code = ErrorCode::OUTCOME_UNKNOWN;
        let message = written(|buffer| message::write_error(buffer, exchange, code, ""));
        bench.message(FIRST, copies, LOCK, &message);
        assert_eq!(bench.seen(), [Seen::Error { exchange, code, execution, diagnostic: String::new() }]);
    }
}

#[test]
fn echoed_data_that_differ_are_not_understood() {
    let mut bench = bench();
    let exchange = bench.protocols.send_echo(&mut bench.device, NOW, &device(FIRST), b"data").unwrap();
    bench.message(FIRST, 1, ECHO, &response(exchange, b"date"));
    assert_eq!(bench.seen(), [Seen::NotUnderstood { exchange }]);
}

#[test]
fn a_copy_waits_until_the_last_one_is_sent() {
    let mut bench = bench();
    bench.device.data_results.push_back(Status::Blocked);
    let exchange = ask(&mut bench).unwrap();
    let repeated = bench.protocols.repeat_request(&mut bench.device, NOW, exchange);
    assert_eq!(repeated, Err(Refusal::StillSending));
    // The application gives up: the transfer is cancelled.
    let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
    assert_eq!(unknown.copies, 1);
    assert_eq!(bench.device.calls.last(), Some(&Call::Cancel { number: 1 }));
}

#[test]
fn a_stored_request_is_as_long_as_the_memory_allows() {
    let mut bench = bench();
    let whole = bench.protocols.longest_request_body() + REQUEST_HEADER_LENGTH;
    let of_session = |exchange_number| {
        let exchange = ExchangeId { boot_count: BOOT - 1, exchange_number };
        let header = message::RequestHeader { exchange, responder_boot_count: PEER_BOOT, max_response_length: 1 };
        let mut message = written(|buffer| message::write_request(buffer, &header, [b"", &[]]));
        message.resize(whole, 0);
        message
    };
    let first = device(FIRST);
    let mut message = of_session(0);
    message.push(0);
    let refused = bench.protocols.resume_request(&mut bench.device, NOW, &first, LOCK, &message);
    assert_eq!(refused, Err(Refusal::TooLong));
    message.pop();
    let resumed = bench.protocols.resume_request(&mut bench.device, NOW, &first, LOCK, &message);
    assert_eq!(bench.protocols.request_message(resumed.unwrap()), Some(&message[..]));
}

#[test]
fn the_causes_have_words() {
    let causes = [
        (Cause::RequestCut(EndReason::PeerRestarted), "request"),
        (Cause::ResponseCut(EndReason::PeerRestarted), "response"),
        (Cause::RequestRefused(Status::NotPermitted), "refused"),
        (Cause::PeerRestarted, "session"),
        (Cause::Stopped, "stopped"),
    ];
    for (cause, word) in causes {
        assert!(cause.to_string().contains(word), "{cause}");
    }
}

#[test]
fn an_answer_to_an_earlier_copy_stops_the_one_being_sent() {
    let mut bench = bench();
    let exchange = ask(&mut bench).unwrap();
    bench.device.data_results.push_back(Status::Blocked);
    bench.device.data_results.push_back(Status::Blocked);
    bench.protocols.repeat_request(&mut bench.device, NOW, exchange).unwrap();
    bench.message(FIRST, 1, LOCK, &response(exchange, b"done"));
    bench.protocols.advance(&mut bench.device, NOW);
    let cancelled = bench.device.calls.iter().filter(|call| **call == Call::Cancel { number: 2 });
    assert_eq!(cancelled.count(), 1);
    assert_eq!(bench.seen(), [Seen::Response { exchange, body: b"done".to_vec() }]);
}

#[test]
fn what_the_logical_device_reported_last_is_the_cause() {
    let first = device(FIRST);
    let cut = Event::TransferEnded { transfer: outgoing(FIRST, 1), reason: EndReason::PeerRestarted };
    let events = [
        (cut, Some(Cause::RequestCut(EndReason::PeerRestarted))),
        (Event::PeerSessionStarted { device: first }, Some(Cause::PeerRestarted)),
        (Event::KeyRevocationChanged { device: first, revoked: true }, Some(Cause::PeerKeyRevoked)),
        (Event::KeyRevocationChanged { device: first, revoked: false }, None),
        (Event::CopiedKeyEvidence { device: first }, Some(Cause::PeerKeyCopied)),
        (Event::SuspensionChanged { device: first, suspended: true }, Some(Cause::PeerSuspended)),
        (Event::SuspensionChanged { device: device(SECOND), suspended: true }, None),
        (Event::Stopped { reason: StopReason::OwnKeyCopied }, Some(Cause::Stopped)),
        (Event::Ready, None),
    ];
    for (event, cause) in events {
        let mut bench = bench();
        let exchange = ask(&mut bench).unwrap();
        let _ = bench.event(event);
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, cause, "{event:?}");
    }
}

#[test]
fn the_suspension_of_this_device_is_a_cause() {
    let own = device(THIRD + 1);
    // Another device is suspended, while this one is and while it is not.
    let cases = [(own, true, Some(Cause::Suspended)), (own, false, None), (device(SECOND), true, None)];
    for (suspended_device, suspended, cause) in cases {
        let mut bench = bench();
        let exchange = ask(&mut bench).unwrap();
        bench.device.state.suspended = suspended;
        let _ = bench.event(Event::SuspensionChanged { device: suspended_device, suspended: true });
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, cause);
    }
}

#[test]
fn the_end_of_the_transfer_of_one_request_says_nothing_of_another() {
    let mut bench = bench();
    let exchanges = [ask(&mut bench).unwrap(), ask(&mut bench).unwrap()];
    let reason = EndReason::PeerRestarted;
    let _ = bench.ended(outgoing(FIRST, 2), reason);
    for (exchange, cause) in exchanges.into_iter().zip([None, Some(Cause::RequestCut(reason))]) {
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, cause);
    }
}

/// A cause that was reported before a new session of this device stays: only the exchanges whose
/// transfer was still open lose it to the session.
#[test]
fn a_new_session_is_the_cause_only_where_a_transfer_was_open() {
    let reason = EndReason::PeerRestarted;
    let cut = Event::TransferEnded { transfer: outgoing(FIRST, 1), reason };
    for (earlier, cause) in [(None, Cause::TransfersRestarted), (Some(cut), Cause::RequestCut(reason))] {
        let mut bench = bench();
        let exchange = ask(&mut bench).unwrap();
        if let Some(event) = earlier {
            let _ = bench.event(event);
        }
        bench.device.state.boot_count += 1;
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, Some(cause));
    }
}

#[test]
fn the_end_of_the_transfer_of_a_response_is_a_cause() {
    let mut bench = bench();
    let exchange = ask(&mut bench).unwrap();
    assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &response(exchange, &[0; 1015]));
    let other = ask(&mut bench).unwrap();
    let _ = bench.ended(incoming(FIRST, 1), EndReason::PeerRestarted);
    let cut = Some(Cause::ResponseCut(EndReason::PeerRestarted));
    for (exchange, cause) in [(exchange, cut), (other, None)] {
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, cause);
    }
}

/// Another device chooses the exchange identifier of its own messages.
#[test]
fn only_the_end_of_an_answer_is_a_cause() {
    type Write = fn(&mut [u8], ExchangeId) -> Option<usize>;
    let notification: Write = |buffer, exchange| message::write_notification(buffer, exchange, &[READ; 1015]);
    let request: Write = |buffer, exchange| {
        let header = message::RequestHeader { exchange, responder_boot_count: BOOT, max_response_length: 1 };
        message::write_request(buffer, &header, [&[READ; 1007], &[]])
    };
    for (protocol, write) in [(LOCK, notification), (LOCK, request), (MIXED, request)] {
        let mut bench = bench();
        let exchange = ask(&mut bench).unwrap();
        assert_eq!(bench.open(FIRST, 1, 2, protocol), Handled::Taken);
        let _ = bench.packet(FIRST, 1, 1, false, &written(|buffer| write(buffer, exchange)));
        assert!(bench.protocols.tables.incoming.iter().any(Option::is_some));
        let _ = bench.ended(incoming(FIRST, 1), EndReason::PeerRestarted);
        let unknown = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
        assert_eq!(unknown.cause, None, "{protocol:x}");
    }
}

#[test]
fn a_wipe_erases_every_message() {
    let mut bench = bench();
    let exchange = ask(&mut bench).unwrap();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"secret"));
    bench.protocols.wipe();
    assert_eq!(bench.protocols.request_message(exchange), None);
    assert_eq!(bench.seen(), []);
    let tables = &bench.protocols.tables;
    for area in [&*tables.requests, &*tables.outgoing_messages, &*tables.incoming_messages] {
        assert!(area.iter().all(|byte| matches!(*byte, 0 | UNWRITTEN)));
    }
    assert_eq!(ask(&mut bench), Err(Refusal::SessionBeganBefore));
}

#[test]
fn a_definition_that_breaks_the_specification_is_refused() {
    let [echo, lock, _, files, description, receipt] = definitions();
    let mut wrong = vec![
        ProtocolDefinition { number: 0, private_name: "", ..files },
        ProtocolDefinition { number: ECHO, private_name: "", ..files },
        ProtocolDefinition { private_name: "com.example.echo", ..echo },
        ProtocolDefinition { number: 0x0004, ..lock },
    ];
    for private_name in ["", "lamp", "com..lamp", ".lamp", "com.example.l\u{e4}mp", "com.example lamp"] {
        wrong.push(ProtocolDefinition { private_name, ..files });
    }
    let form = |change: fn(&mut RequestResponse<'static>), definition: ProtocolDefinition<'static>| {
        let Form::RequestResponse(mut form) = definition.form else { panic!() };
        change(&mut form);
        ProtocolDefinition { form: Form::RequestResponse(form), ..definition }
    };
    wrong.push(form(|form| form.longest_request = 2, echo));
    wrong.push(form(|form| form.modes = RequestModes::All(RequestMode::AtMostOnce), echo));
    wrong.push(form(|form| form.notifications = Notifications::Every { longest: 1 }, echo));
    wrong.push(form(|form| form.longest_response = 4, lock));
    wrong.push(form(|form| form.longest_request = 2, description));
    wrong.push(form(|form| form.longest_response = 4, description));
    wrong.push(form(|form| form.longest_response = 2, receipt));
    let mut bench = bench();
    for definition in wrong {
        let refused = bench.protocols.define_protocol(&mut bench.device, definition);
        assert_eq!(refused, Err(Refusal::InvalidDefinition), "{definition:?}");
    }
    assert_eq!(bench.protocols.define_protocol(&mut bench.device, files), Ok(()));
}

/// What a definition promises to take or to answer has a place (`application-protocols.md` 3.5 and
/// 3.6).
#[test]
fn a_definition_without_the_places_it_needs_is_refused() {
    let form = |longest_request, longest_response, notifications| ProtocolDefinition {
        number: LOCK,
        private_name: "com.example.lock",
        form: Form::RequestResponse(RequestResponse {
            longest_request,
            longest_response,
            modes: RequestModes::All(RequestMode::Idempotent),
            notifications,
        }),
    };
    let (none, one) = (Notifications::NotTaken, Notifications::Every { longest: 1 });
    let (requests, long_responses, notified) = (form(1, 1, none), form(0, 2, none), form(0, 0, one));
    let asks_only = form(0, 1, none);
    let (answers, asks) = (ProtocolDefinition::echo(true), ProtocolDefinition::echo(false));
    let without_incoming = Limits { max_incoming_messages: 0, ..limits() };
    let without_share = Limits { max_messages_per_sender: 0, ..limits() };
    let without_outgoing = Limits { max_outgoing_messages: 0, ..limits() };
    let without_length = Limits { longest_message_sent: 0, ..limits() };
    let put_together = [requests, long_responses, notified];
    let not_put_together = [asks_only, answers];
    let answered = [requests, answers];
    let not_answered = [long_responses, asks];
    let cases = [
        (without_incoming, &put_together[..], &not_put_together),
        (without_share, &put_together, &not_put_together),
        (without_outgoing, &answered, &not_answered),
        (without_length, &answered, &not_answered),
    ];
    for (memory, refused, defined) in cases {
        let mut device = Bench::new(limits()).device;
        let mut protocols = protocols_with(memory, &device);
        for definition in refused {
            let result = protocols.define_protocol(&mut device, *definition);
            assert_eq!(result, Err(Refusal::InvalidDefinition), "{memory:?} {definition:?}");
        }
        for definition in defined {
            assert_eq!(protocols.define_protocol(&mut device, *definition), Ok(()), "{memory:?} {definition:?}");
        }
    }
}
