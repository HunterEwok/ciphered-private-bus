// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Request and Response between two devices, with losses, copies and new sessions
//! (`application-protocols.md` Appendix B).

use cpb::codec::MAX_PAYLOAD_LENGTH;

use cpb::device::events::EVENT_KIND_TRANSFER_WRITABLE;

use crate::unit_support::*;
use crate::*;

const OPEN: &[u8] = b"open";
const DONE: &[u8] = b"done";

fn response(exchange: ExchangeId, body: &[u8]) -> Seen {
    Seen::Response { exchange, body: body.to_vec() }
}

fn error(exchange: ExchangeId, code: ErrorCode, execution: Execution, cause: LogCause) -> Seen {
    Seen::Error { exchange, code, execution, diagnostic: cause.text().to_owned() }
}

/// A message at least this long is a data packet of [`long_body`] and not a setup packet.
const SHORTEST_DATA: usize = 200;

/// Bytes that differ from packet to packet.
fn long_body(length: usize) -> Vec<u8> {
    // A prime number of values, so that they do not repeat with the length of a packet.
    (0..=250).cycle().take(length).collect()
}

#[test]
fn a_request_is_executed_and_answered() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let events = network.devices[LAMP].seen();
    let [Seen::Request { request, exchange: asked, mode, body }] = events.as_slice() else { panic!("{events:?}") };
    assert_eq!((*asked, *mode, body.as_slice()), (exchange, RequestMode::AtMostOnce, OPEN));
    assert_eq!(network.devices[LAMP].protocols.request_body(*request), Some(OPEN));
    assert_eq!(network.respond(*request, DONE), Ok(true));
    assert_eq!(network.respond(*request, DONE), Err(Refusal::NotHeld));
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
    assert_eq!(network.devices[PHONE].protocols.request_message(exchange), None);
}

#[test]
fn a_lost_request_is_executed_when_another_copy_arrives() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run_losing(PHONE);
    assert_eq!(network.devices[LAMP].seen(), []);
    network.repeat(exchange).unwrap();
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
}

#[test]
fn copies_of_a_request_are_executed_once_and_bring_the_same_response() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    // While it is being executed.
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[LAMP].causes(), [LogCause::AlreadyExecuting]);
    // After it was executed, the response being lost each time.
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);
    network.repeat(exchange).unwrap();
    network.run_losing(LAMP);
    assert_eq!(network.devices[PHONE].seen(), []);
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
}

#[test]
fn messages_of_several_packets_come_whole_in_any_order_of_packets() {
    // Two messages end exactly with a full packet, and none has an empty last one.
    for (asked, answered) in [(1200, 2500), (2048 - REQUEST_HEADER_LENGTH, 3072 - EXCHANGE_HEADER_LENGTH)] {
        let mut network = Network::new();
        let (body, answer) = (long_body(asked), long_body(answered));
        let exchange = network.ask(LOCK, &body);
        network.run_with(|round| {
            // Data packets are longer than any setup packet; they are turned around behind those.
            round.make_contiguous().sort_by_key(|message| message.bytes.len());
        });
        let events = network.devices[LAMP].seen();
        let [Seen::Request { request, body: taken, .. }] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(*taken, body);
        network.respond(*request, &answer).unwrap();
        network.run();
        assert_eq!(network.devices[PHONE].seen(), [response(exchange, &answer)]);
        assert_eq!(network.devices[PHONE].causes(), []);
    }
}

#[test]
fn a_response_with_a_lost_packet_is_not_taken_and_comes_again() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    let answer = long_body(2500);
    network.respond(request, &answer).unwrap();
    let mut lost = false;
    network.run_with(|round| {
        round.retain(|message| {
            let drop = !lost && message.from == LAMP && message.bytes.len() > MAX_PAYLOAD_LENGTH;
            lost |= drop;
            !drop
        });
    });
    assert!(lost);
    assert_eq!(network.devices[PHONE].seen(), []);
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, &answer)]);
}

#[test]
fn a_new_session_of_the_responder_does_not_execute_an_old_request() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run_losing(PHONE);
    network.restart_session(LAMP);
    assert_eq!(network.repeat(exchange), Ok(2));
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    let unknown = error(exchange, ErrorCode::OUTCOME_UNKNOWN, Execution::PossiblyExecuted, LogCause::OldRequest);
    assert_eq!(network.devices[PHONE].seen(), [unknown]);
}

#[test]
fn a_responder_that_kept_its_memory_gives_the_response_in_its_new_session() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    network.restart_session(LAMP);
    // The request is still being executed: a copy is not executed as well.
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);
    network.restart_session(LAMP);
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
}

#[test]
fn an_exchange_outlives_the_session_of_the_requester() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);
    network.restart_session(PHONE);
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
    // Identifiers grow from session to session.
    let next = network.ask(LOCK, OPEN);
    assert!(next > exchange && next.exchange_number == 0);
}

#[test]
fn a_stored_request_goes_on_after_a_restart_of_the_requester() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    let exchange = network.ask(LOCK, OPEN);
    let stored = network.devices[PHONE].protocols.request_message(exchange).unwrap().to_vec();
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);

    // The memory of the protocols is lost with the restart.
    let phone = &mut network.devices[PHONE];
    phone.protocols = protocols_with(limits(), &phone.core);
    for definition in definitions() {
        phone.protocols.define_protocol(&mut phone.core, definition).unwrap();
    }
    let (core, protocols, now) = network.at(PHONE);
    let refused = protocols.resume_request(core, now, &lamp, LOCK, &stored);
    assert_eq!(refused, Err(Refusal::InvalidArgument), "an identifier of the running session");
    let refused = protocols.send_request(core, now, &lamp, LOCK, 1, OPEN);
    assert_eq!(refused, Err(Refusal::SessionBeganBefore));
    network.restart_session(PHONE);

    let (core, protocols, now) = network.at(PHONE);
    assert_eq!(protocols.resume_request(core, now, &lamp, LOCK, &stored), Ok(exchange));
    let again = protocols.resume_request(core, now, &lamp, LOCK, &stored);
    assert_eq!(again, Err(Refusal::InvalidArgument), "an exchange that is held");
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
}

#[test]
fn protocols_made_again_in_a_session_execute_nothing_at_most_once() {
    let mut network = Network::new();
    network.ask(LOCK, OPEN);
    let lamp = &mut network.devices[LAMP];
    lamp.protocols = protocols_with(limits(), &lamp.core);
    for definition in definitions() {
        lamp.protocols.define_protocol(&mut lamp.core, definition).unwrap();
    }
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[LAMP].causes(), [LogCause::SessionBeganBefore]);
    // An idempotent request may be executed again.
    network.ask(MIXED, &[READ]);
    network.run();
    network.request_at_lamp();
}

#[test]
fn the_outcome_is_unknown_when_the_application_stops_waiting() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    let (core, protocols, now) = network.at(PHONE);
    let unknown = protocols.stop_waiting(core, now, exchange).unwrap();
    assert_eq!(unknown, Unknown { copies: 1, cause: None });
    assert_eq!(protocols.stop_waiting(core, now, exchange), Err(Refusal::NotHeld));
    network.respond(request, DONE).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), []);
    assert_eq!(network.devices[PHONE].causes(), [LogCause::NoSuchExchange]);
}

#[test]
fn the_last_report_of_the_logical_device_comes_with_the_outcome() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run_losing(PHONE);
    network.restart_session(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let unknown = protocols.stop_waiting(core, now, exchange).unwrap();
    assert_eq!(unknown, Unknown { copies: 1, cause: Some(Cause::PeerRestarted) });
}

#[test]
fn a_response_longer_than_asked_is_an_error() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let exchange = protocols.send_request(core, now, &lamp, LOCK, 1, OPEN).unwrap();
    network.run();
    let request = network.request_at_lamp();
    assert_eq!(network.respond(request, &long_body(1024)), Ok(false));
    network.run();
    let refusal = ErrorCode::RESPONSE_TOO_LONG;
    let refused = error(exchange, refusal, Execution::PossiblyExecuted, LogCause::ResponseTooLong);
    assert_eq!(network.devices[PHONE].seen(), [refused]);
}

#[test]
fn a_response_that_does_not_fit_in_the_memory_leaves_the_request_open() {
    let smaller = Limits { longest_message_sent: 1, ..limits() };
    let mut network = Network::with(smaller, core_limits());
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    assert_eq!(network.respond(request, &long_body(1024)), Err(Refusal::TooLong));
    let (core, protocols, now) = network.at(LAMP);
    protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    protocols.send_error(core, now, request, ErrorCode::EXECUTION_FAILED, "no memory").unwrap();
    network.run();
    // In release mode the cause stays with the device that has it.
    let failed = Seen::Error {
        exchange,
        code: ErrorCode::EXECUTION_FAILED,
        execution: Execution::PossiblyExecuted,
        diagnostic: String::new(),
    };
    assert_eq!(network.devices[PHONE].seen(), [failed]);
}

#[test]
fn an_idempotent_request_is_executed_for_every_copy() {
    let mut network = Network::new();
    let exchange = network.ask(MIXED, &[READ]);
    network.run();
    let first = network.request_at_lamp();
    network.repeat(exchange).unwrap();
    network.run();
    let second = network.request_at_lamp();
    assert_ne!(first, second);
    network.respond(second, b"new").unwrap();
    network.respond(first, b"old").unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, b"new")]);
    assert_eq!(network.devices[PHONE].causes(), [LogCause::NoSuchExchange]);
}

#[test]
fn a_request_whose_mode_is_not_told_is_malformed() {
    let mut network = Network::new();
    let exchange = network.ask(MIXED, &[]);
    network.run();
    let code = ErrorCode::MALFORMED_REQUEST;
    let malformed = error(exchange, code, Execution::NotExecuted, LogCause::ModeNotTold);
    assert_eq!(network.devices[PHONE].seen(), [malformed]);
    assert_eq!(network.devices[LAMP].seen(), []);
}

#[test]
fn a_response_given_up_for_others_is_not_kept() {
    let mut network = Network::new();
    let exchange = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);
    let phone = network.reference(PHONE);
    for _ in 0..limits().max_outgoing_messages {
        let (core, protocols, now) = network.at(LAMP);
        protocols.send_notification(core, now, &phone, MIXED, b"on").unwrap();
        network.run();
    }
    network.devices[PHONE].seen();
    network.repeat(exchange).unwrap();
    network.run();
    let code = ErrorCode::RESPONSE_NOT_KEPT;
    let not_kept = error(exchange, code, Execution::Executed, LogCause::ResponseNotKept);
    assert_eq!(network.devices[PHONE].seen(), [not_kept]);
    assert_eq!(network.devices[LAMP].seen(), []);
}

#[test]
fn a_forgotten_request_is_not_executed_again() {
    let mut network = Network::new();
    let first = network.ask(LOCK, OPEN);
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run_losing(LAMP);
    for _ in 0..limits().max_request_records {
        let exchange = network.ask(LOCK, OPEN);
        network.run();
        let request = network.request_at_lamp();
        network.respond(request, DONE).unwrap();
        network.run();
        assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
    }
    network.repeat(first).unwrap();
    network.run();
    assert_eq!(network.devices[LAMP].seen(), []);
    let unknown = error(first, ErrorCode::OUTCOME_UNKNOWN, Execution::PossiblyExecuted, LogCause::OldRequest);
    assert_eq!(network.devices[PHONE].seen(), [unknown]);
}

#[test]
fn a_request_refused_for_want_of_room_is_never_executed() {
    let mut network = Network::new();
    let asked: Vec<_> = (0..3).map(|_| network.ask(LOCK, OPEN)).collect();
    network.run();
    // Two places are the share of one device.
    let requests: Vec<_> = network.devices[LAMP]
        .seen()
        .into_iter()
        .map(|event| match event {
            Seen::Request { request, .. } => request,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(requests.len(), 2);
    network.devices[PHONE].protocols.poll_event();
    for request in requests {
        network.respond(request, DONE).unwrap();
    }
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(asked[0], DONE), response(asked[1], DONE)]);
    assert_eq!(network.devices[LAMP].causes(), [LogCause::NoRoomForRequest]);
}

#[test]
fn a_late_copy_of_a_refused_request_gets_the_same_error() {
    let mut network = Network::new();
    let first = network.ask(LOCK, OPEN);
    network.ask(LOCK, OPEN);
    let refused = network.ask(LOCK, OPEN);
    network.run_with(|round| round.retain(|message| message.to != PHONE));
    let events = network.devices[LAMP].seen();
    let Some(Seen::Request { request, exchange, .. }) = events.first() else { panic!("{events:?}") };
    assert_eq!(*exchange, first);
    network.respond(*request, DONE).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(first, DONE)]);
    // There is room now, but the request was refused before.
    network.repeat(refused).unwrap();
    network.run();
    let busy = error(refused, ErrorCode::BUSY, Execution::NotExecuted, LogCause::NoRoomForRequest);
    assert_eq!(network.devices[PHONE].seen(), [busy]);
    assert_eq!(network.devices[LAMP].seen(), []);
}

#[test]
fn a_request_longer_than_the_responder_takes_is_refused() {
    let mut network = Network::new();
    let mut definition = definitions()[1];
    if let Form::RequestResponse(form) = &mut definition.form {
        form.longest_request = 1;
    }
    let (core, protocols, _) = network.at(LAMP);
    protocols.define_protocol(core, definition).unwrap();
    let exchange = network.ask(LOCK, &long_body(1500));
    network.run();
    let refusal = ErrorCode::REQUEST_TOO_LONG;
    let refused = error(exchange, refusal, Execution::NotExecuted, LogCause::RequestTooLong);
    assert_eq!(network.devices[PHONE].seen(), [refused]);
}

#[test]
fn a_notification_is_taken_once_where_the_protocol_asks_for_it() {
    let mut network = Network::new();
    let phone = network.reference(PHONE);
    let (core, protocols, now) = network.at(LAMP);
    let opened = protocols.send_notification(core, now, &phone, LOCK, b"opened").unwrap();
    let on = protocols.send_notification(core, now, &phone, MIXED, b"on").unwrap();
    network.run();
    let once = Seen::Notification { protocol: LOCK, exchange: opened, body: b"opened".to_vec() };
    let every = Seen::Notification { protocol: MIXED, exchange: on, body: b"on".to_vec() };
    assert_eq!(network.devices[PHONE].seen(), [once, every.clone()]);
    for notification in [opened, on] {
        let (core, protocols, now) = network.at(LAMP);
        protocols.repeat_notification(core, now, notification).unwrap();
    }
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [every]);
    assert_eq!(network.devices[PHONE].causes(), [LogCause::NotificationTakenBefore]);
    // A new session of the receiver does not make it take the notification again.
    network.restart_session(PHONE);
    let (core, protocols, now) = network.at(LAMP);
    protocols.repeat_notification(core, now, opened).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), []);
}

#[test]
fn transfers_of_another_form_are_for_the_application() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    let now = network.now;
    let core = &mut network.devices[PHONE].core;
    let transfer = core.open_transfer(now, lamp.as_bytes(), 1, FILES).unwrap();
    core.send_data(now, lamp.as_bytes(), transfer, 1, true, b"file").unwrap();
    let (core, protocols, now) = network.at(PHONE);
    protocols.send_echo(core, now, &lamp, b"probe").unwrap();
    network.run();
    let events = &network.devices[LAMP].for_application;
    assert_eq!(events.len(), 2, "{events:?}");
    let kinds: Vec<_> = network.devices[PHONE].for_application.iter().map(|event| event.kind()).collect();
    assert_eq!(kinds, [EVENT_KIND_TRANSFER_WRITABLE], "of its own transfer, not of the messages");
    assert_eq!(network.devices[LAMP].causes(), []);
}

#[test]
fn many_exchanges_do_not_use_up_the_places_of_the_logical_device() {
    let mut network = Network::new();
    for _ in 0..20 {
        let exchange = network.ask(LOCK, &long_body(1500));
        network.run();
        let request = network.request_at_lamp();
        network.respond(request, &long_body(3000)).unwrap();
        network.run();
        assert_eq!(network.devices[PHONE].seen(), [response(exchange, &long_body(3000))]);
    }
    for device in [LAMP, PHONE] {
        assert_eq!(network.devices[device].causes(), []);
    }
}

#[test]
fn unfinished_requests_give_way_to_later_ones() {
    let mut network = Network::new();
    let body = long_body(1500);
    // The second data packet of each of these is lost: they hold places for as long as they may.
    for _ in 0..8 {
        let exchange = network.ask(LOCK, &body);
        network.run_with(|round| {
            round.retain(|message| !(SHORTEST_DATA..MAX_PAYLOAD_LENGTH).contains(&message.bytes.len()));
        });
        assert_eq!(network.devices[LAMP].seen(), []);
        let (core, protocols, now) = network.at(PHONE);
        protocols.stop_waiting(core, now, exchange).unwrap();
    }
    network.devices[LAMP].causes();
    assert_eq!(network.devices[LAMP].seen(), []);
    let exchange = network.ask(LOCK, &body);
    network.run();
    let request = network.request_at_lamp();
    network.respond(request, DONE).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [response(exchange, DONE)]);
}
