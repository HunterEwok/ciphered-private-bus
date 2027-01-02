// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The memory for messages: the protocols write into it only the messages themselves, show none of
//! what lay there before, and leave none of a message behind.

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::events::{Event, PayloadPlace};
use cpb::device::transfers::EndReason;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

/// Bytes of each place for a message under [`limits`].
const PLACE_LENGTH: usize = 3 * MAX_PAYLOAD_LENGTH;
/// The data packets of the longest message under [`limits`].
const MOST_PACKETS: u32 = 3;
const TRANSFER: u32 = 1;
const OWN_BODY: &[u8] = b"open";
const REQUEST_LENGTH: usize = REQUEST_HEADER_LENGTH + OWN_BODY.len();
/// Bytes of a response or notification with this body.
const SHORT_MESSAGE_LENGTH: usize = EXCHANGE_HEADER_LENGTH + OWN_BODY.len();
const END_OF_SECOND_PACKET: usize = 2 * MAX_PAYLOAD_LENGTH;

fn bench() -> Bench {
    Bench::new(limits())
}

fn ask(bench: &mut Bench, body: &[u8]) -> ExchangeId {
    bench.protocols.send_request(&mut bench.device, NOW, &device(FIRST), LOCK, 1, body).unwrap()
}

/// A body whose notification takes [`MOST_PACKETS`] data packets.
fn long_body() -> Vec<u8> {
    (0..u8::MAX).filter(|byte| *byte != UNWRITTEN).cycle().take(5 * MAX_PAYLOAD_LENGTH / 2).collect()
}

/// Gives the packets `order` of `message` in the transfer [`TRANSFER`] of `protocol`, already open.
fn give(bench: &mut Bench, message: &[u8], order: &[u32]) {
    let packets: Vec<_> = (1..).zip(message.chunks(MAX_PAYLOAD_LENGTH)).collect();
    for wanted in order {
        let (number, payload) = packets.iter().find(|(number, _)| number == wanted).unwrap();
        let _ = bench.packet(FIRST, TRANSFER, *number, *number == MOST_PACKETS, payload);
    }
}

/// The first place of `area` has zeros in its first `written` bytes and nothing new behind them; the
/// other places are as they were.
#[track_caller]
fn assert_erased(area: &[u8], written: usize) {
    let (erased, rest) = area.split_at(written);
    assert!(erased.iter().all(|byte| *byte == 0));
    assert_eq!(rest.iter().position(|byte| *byte != UNWRITTEN), None);
}

#[test]
fn the_memory_for_messages_is_not_touched_when_the_protocols_are_made() {
    let bench = bench();
    let tables = &bench.protocols.tables;
    for area in [&*tables.requests, &*tables.outgoing_messages, &*tables.incoming_messages] {
        assert!(!area.is_empty());
        assert_erased(area, 0);
    }
}

#[test]
fn a_request_is_erased_as_far_as_it_was_written() {
    let mut bench = bench();
    let exchange = ask(&mut bench, OWN_BODY);
    let _ = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange).unwrap();
    assert_erased(bench.protocols.tables.requests, REQUEST_LENGTH);
}

/// A short answer lies where its request lay, and is longer or shorter than it.
#[test]
fn an_answer_in_the_place_of_its_request_is_erased_with_it() {
    for length in [1, MAX_PAYLOAD_LENGTH - EXCHANGE_HEADER_LENGTH] {
        let mut bench = bench();
        let exchange = ask(&mut bench, OWN_BODY);
        let body = vec![7; length];
        bench.message(FIRST, TRANSFER, LOCK, &written(|place| message::write_response(place, exchange, &body)));
        assert_eq!(bench.seen(), [Seen::Response { exchange, body }]);
        assert_erased(bench.protocols.tables.requests, REQUEST_LENGTH.max(length));
    }
    let mut bench = bench();
    let exchange = ask(&mut bench, b"");
    let code = ErrorCode::BUSY;
    let diagnostic = "a diagnostic that is longer than the request";
    bench.message(FIRST, TRANSFER, LOCK, &written(|place| message::write_error(place, exchange, code, diagnostic)));
    let execution = code.execution();
    assert_eq!(bench.seen(), [Seen::Error { exchange, code, execution, diagnostic: diagnostic.to_owned() }]);
    assert_erased(bench.protocols.tables.requests, diagnostic.len());
}

#[test]
fn an_answer_is_erased_as_far_as_it_was_written_once_it_is_sent() {
    let mut bench = bench();
    bench.message(FIRST, TRANSFER, ECHO, &request(1, BOOT, 1, OWN_BODY));
    assert_eq!(bench.sent().len(), 1);
    assert_erased(bench.protocols.tables.outgoing_messages, SHORT_MESSAGE_LENGTH);

    bench.message(FIRST, TRANSFER + 1, DEVICE_DESCRIPTION, &request(2, BOOT, 1, &[0]));
    let sent = bench.sent();
    assert!(sent[0].len() > SHORT_MESSAGE_LENGTH);
    assert!(!sent[0].contains(&UNWRITTEN));
    assert_erased(bench.protocols.tables.outgoing_messages, sent[0].len());
}

#[test]
fn a_message_put_together_in_any_order_has_only_its_own_bytes() {
    let body = long_body();
    let message = notification(1, &body);
    for order in [[1, 2, 3], [3, 2, 1], [2, 3, 1], [3, 1, 2]] {
        let mut bench = bench();
        let _ = bench.open(FIRST, TRANSFER, MOST_PACKETS, LOCK);
        give(&mut bench, &message, &order);
        let expected = Seen::Notification { protocol: LOCK, exchange: exchange_of_peer(1), body: body.clone() };
        assert_eq!(bench.seen(), [expected]);
        assert_erased(bench.protocols.tables.incoming_messages, message.len());
    }
}

/// The bytes of packets that did not come are erased with those that lie behind them.
#[test]
fn an_unfinished_message_is_erased_as_far_as_its_furthest_packet() {
    let message = notification(1, &long_body());
    for (order, written) in [(&[1][..], 1), (&[2], 2), (&[2, 1], 2)] {
        let mut bench = bench();
        let _ = bench.open(FIRST, TRANSFER, MOST_PACKETS, LOCK);
        give(&mut bench, &message, order);
        let _ = bench.ended(incoming(FIRST, TRANSFER), EndReason::PeerRestarted);
        assert_erased(bench.protocols.tables.incoming_messages, written * MAX_PAYLOAD_LENGTH);
    }
    let mut bench = bench();
    let _ = bench.open(FIRST, TRANSFER, MOST_PACKETS, LOCK);
    give(&mut bench, &message, &[3]);
    let _ = bench.ended(incoming(FIRST, TRANSFER), EndReason::PeerRestarted);
    assert_erased(bench.protocols.tables.incoming_messages, message.len());
}

/// An application defines a protocol anew while a transfer of it is open. The packets that came before
/// went to the application, so the message has a gap, which no one is shown.
#[test]
fn a_message_whose_earlier_packets_went_to_the_application_is_discarded() {
    let message = notification(1, &long_body());
    for (before, after) in [(1, [2, 3]), (2, [1, 3]), (3, [1, 2])] {
        let mut bench = bench();
        let _ = bench.open(FIRST, TRANSFER, MOST_PACKETS, FILES);
        give(&mut bench, &message, &[before]);
        let [_, lock, ..] = definitions();
        let files = ProtocolDefinition { number: FILES, private_name: "com.example.files", ..lock };
        bench.protocols.define_protocol(&mut bench.device, files).unwrap();
        give(&mut bench, &message, &after);
        assert_eq!(bench.seen(), [], "{before}");
        assert_eq!(bench.causes(), [LogCause::ProtocolNotTaken], "{before}");
        let written = bench.protocols.tables.incoming_messages.iter().any(|byte| !matches!(*byte, 0 | UNWRITTEN));
        assert!(!written, "{before}");
    }
}

#[test]
fn a_response_that_does_not_fit_leaves_nothing_behind() {
    let mut bench = bench();
    bench.message(FIRST, TRANSFER, LOCK, &request(1, BOOT, MOST_PACKETS + 1, b"open"));
    let asked = match bench.seen().as_slice() {
        [Seen::Request { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    let refused = bench.protocols.send_response(&mut bench.device, NOW, asked, &[1; PLACE_LENGTH]);
    assert_eq!(refused, Err(Refusal::TooLong));
    assert_erased(bench.protocols.tables.outgoing_messages, 0);
    let body = [1; PLACE_LENGTH - EXCHANGE_HEADER_LENGTH];
    assert_eq!(bench.protocols.send_response(&mut bench.device, NOW, asked, &body), Ok(true));
    bench.protocols.wipe();
    assert_erased(bench.protocols.tables.outgoing_messages, PLACE_LENGTH);
}

/// A table can have more entries than the limits need; the memory for messages has no place for them.
#[test]
fn more_entries_than_places_for_messages_hold_no_further_message() {
    let mut device = bench().device;
    let plan = limits().plan(device.max_open_transfers(), device.receive_window()).unwrap();
    let larger = Plan { exchanges: plan.exchanges + 1, request_bytes: plan.request_bytes + PLACE_LENGTH / 2, ..plan };
    let mut protocols = ApplicationProtocols::new(limits(), tables_of(&larger), &device).unwrap();
    for definition in definitions() {
        protocols.define_protocol(&mut device, definition).unwrap();
    }
    let mut resume = |exchange_number| {
        let header = message::RequestHeader {
            exchange: ExchangeId { boot_count: BOOT - 1, exchange_number },
            responder_boot_count: PEER_BOOT,
            max_response_length: 1,
        };
        let request = written(|place| message::write_request(place, &header, [b"open", &[]]));
        protocols.resume_request(&mut device, NOW, &unit_scripted::device(FIRST), LOCK, &request).map(|_| ())
    };
    assert_eq!([0, 1, 2, 3].map(&mut resume), [Ok(()), Ok(()), Ok(()), Err(Refusal::NoRoom)]);
}

/// A device whose session, in which the protocols can send, has not started yet.
fn device_before_its_session() -> Scripted {
    let Bench { mut device, .. } = bench();
    device.state.boot_count = BOOT - 1;
    device
}

/// Gives the protocols an unfinished message of each kind: a request and a notification of their own,
/// and packet 2 of a notification of another device. Gives the bytes written in each area.
fn leave_unfinished(protocols: &mut ApplicationProtocols<'_>, device: &mut Scripted) -> [usize; 3] {
    for definition in definitions() {
        protocols.define_protocol(device, definition).unwrap();
    }
    device.state.boot_count = BOOT;
    let receiver = unit_scripted::device(FIRST);
    protocols.send_request(device, NOW, &receiver, LOCK, 1, OWN_BODY).unwrap();
    protocols.send_notification(device, NOW, &receiver, LOCK, OWN_BODY).unwrap();
    let transfer = incoming(FIRST, TRANSFER);
    let opened = Event::TransferOpened {
        transfer,
        max_transfer_length: MOST_PACKETS,
        receive_limit: MOST_PACKETS,
        application_protocol: LOCK,
    };
    let _ = protocols.handle_event(device, NOW, &opened, 1);
    device.lend(&[1; MAX_PAYLOAD_LENGTH]);
    let packet = Event::PacketAccepted {
        transfer,
        packet_number: number_of(2),
        end_of_transfer: false,
        payload: PayloadPlace::default(),
    };
    let _ = protocols.handle_event(device, NOW, &packet, 2);
    [REQUEST_LENGTH, SHORT_MESSAGE_LENGTH, END_OF_SECOND_PACKET]
}

#[test]
fn a_wipe_leaves_nothing_of_a_message() {
    let mut device = device_before_its_session();
    let mut protocols = new_protocols(limits(), &device);
    let written = leave_unfinished(&mut protocols, &mut device);
    protocols.wipe();
    let tables = &protocols.tables;
    for (area, written) in
        [&*tables.requests, &*tables.outgoing_messages, &*tables.incoming_messages].into_iter().zip(written)
    {
        assert_erased(area, written);
    }
}

#[test]
fn nothing_of_a_message_outlives_the_protocols() {
    let mut device = device_before_its_session();
    let plan = limits().plan(device.max_open_transfers(), device.receive_window()).unwrap();
    let mut areas =
        [plan.request_bytes, plan.outgoing_bytes, plan.incoming_bytes].map(|length| vec![UNWRITTEN; length]);
    let written = {
        let [requests, outgoing_messages, incoming_messages] = &mut areas;
        let without_bytes = Plan { request_bytes: 0, outgoing_bytes: 0, incoming_bytes: 0, ..plan };
        let tables = Tables { requests, outgoing_messages, incoming_messages, ..tables_of(&without_bytes) };
        let mut protocols = ApplicationProtocols::new(limits(), tables, &device).unwrap();
        leave_unfinished(&mut protocols, &mut device)
    };
    for (area, written) in areas.iter().zip(written) {
        assert_erased(area, written);
    }
}
