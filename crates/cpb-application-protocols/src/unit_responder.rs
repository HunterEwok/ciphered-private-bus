// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The table of the responder, line by line and in its order (`application-protocols.md` 3.6), its
//! memory (3.7), notifications (3.8) and the places one device may take (9.4).

use cpb::codec::{MAX_PAYLOAD_LENGTH, Number};
use cpb::device::events::Event;
use cpb::device::transfers::EndReason;
use cpb::status::Status;

use crate::transfers::OwnTransfers;
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

fn bench() -> Bench {
    Bench::new(limits())
}

/// The handles of the requests the application has to execute.
fn requests(bench: &mut Bench) -> Vec<RequestHandle> {
    let events = bench.seen();
    let handles = events.iter().map(|event| match event {
        Seen::Request { request, .. } => *request,
        other => panic!("{other:?}"),
    });
    handles.collect()
}

/// The handles of the requests, without the notifications that wait beside them.
fn requests_after_notifications(bench: &mut Bench) -> Vec<RequestHandle> {
    let events = bench.seen();
    let handles = events.iter().filter_map(|event| match event {
        Seen::Request { request, .. } => Some(*request),
        _ => None,
    });
    handles.collect()
}

fn respond(bench: &mut Bench, request: RequestHandle, body: &[u8]) {
    assert_eq!(bench.protocols.send_response(&mut bench.device, NOW, request, body), Ok(true));
}

#[test]
fn a_program_can_keep_the_name_of_a_request_as_a_number() {
    let mut bench = bench();
    for number in 1..=2 {
        bench.message(FIRST, number, LOCK, &request(number, BOOT, 1, b"open"));
    }
    for name in requests(&mut bench) {
        assert_eq!(RequestHandle::new(name.value()), name);
    }
    assert_ne!(RequestHandle::new(u64::MAX).value(), RequestHandle::new(0).value());
}

#[test]
fn line_1_discards_a_request_without_its_header_or_without_a_response() {
    let mut bench = bench();
    let whole = request(1, BOOT, 1, b"");
    bench.message(FIRST, 1, LOCK, &whole[..whole.len() - 1]);
    bench.message(FIRST, 2, LOCK, &request(2, BOOT, 0, b""));
    assert_eq!(bench.causes(), [LogCause::UnreadableRequest; 2]);
    assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
}

#[test]
fn line_2_discards_a_request_that_cannot_be_answered() {
    type Change = fn(&mut Bench);
    let changes: [Change; 5] = [
        |bench| bench.peer(FIRST).link.may_send_to = false,
        |bench| bench.device.state.suspended = true,
        |bench| bench.peer(FIRST).marks.key_revoked = true,
        |bench| bench.peer(FIRST).marks.key_copied = true,
        |bench| bench.device.peers.clear(),
    ];
    for change in changes {
        let mut bench = bench();
        change(&mut bench);
        bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
        bench.message(FIRST, 2, ECHO, &request(2, BOOT, 1, b"data"));
        assert_eq!(bench.causes(), [LogCause::CannotAnswer; 2]);
        assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
    }
}

#[test]
fn lines_3_to_6_hold_for_requests_of_the_mode_at_most_once_only() {
    let mut bench = bench();
    // An idempotent request does not look at the boot count of the responder.
    bench.message(FIRST, 1, ECHO, &request(1, BOOT - 1, 1, b"data"));
    assert_eq!(bench.sent().len(), 1);
    bench.message(FIRST, 2, LOCK, &request(2, BOOT - 1, 1, b"open"));
    let refused = error(2, ErrorCode::OUTCOME_UNKNOWN, Some(LogCause::OldRequest));
    assert_eq!(bench.sent(), core::slice::from_ref(&refused));
    // The boot count comes before the length and the room.
    assert_eq!(bench.open(FIRST, 3, 3, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 3, 1, false, &request(2, BOOT + 1, 1, &[0; 1007]));
    assert_eq!(bench.sent(), [refused]);
    assert_eq!(bench.seen(), []);
}

#[test]
fn a_refusal_by_its_length_is_remembered_and_a_copy_gets_it_again() {
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 1, 3, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, &[0; 1007]));
    let refused = error(1, ErrorCode::REQUEST_TOO_LONG, Some(LogCause::RequestTooLong));
    assert_eq!(bench.sent(), core::slice::from_ref(&refused));
    // A copy that states a shorter transfer has other bytes; it is refused all the same.
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.sent(), [refused]);
    assert_eq!(bench.seen(), []);
}

#[test]
fn an_error_with_a_code_that_is_not_assigned_is_not_sent() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    for code in [0, 0x000A, 0x7FFF].map(ErrorCode::new) {
        let refused = bench.protocols.send_error(&mut bench.device, NOW, asked, code, "why");
        assert_eq!(refused, Err(Refusal::InvalidArgument), "{code}");
        assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
        assert_eq!(bench.protocols.request_body(asked), Some(&b"open"[..]));
    }
    respond(&mut bench, asked, b"done");
    assert_eq!(bench.sent().len(), 1);
    for (number, code) in (2..).zip([0x0001, 0x0009, 0x8000, 0xFFFF].map(ErrorCode::new)) {
        bench.message(FIRST, number, LOCK, &request(number, BOOT, 1, b"open"));
        let asked = requests(&mut bench)[0];
        assert_eq!(bench.protocols.send_error(&mut bench.device, NOW, asked, code, ""), Ok(()), "{code}");
        assert_eq!(bench.sent(), [error(number, code, None)]);
    }
}

#[test]
fn line_9_refuses_a_packet_that_is_not_full_once_the_message_is_whole() {
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, b"short"));
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    let _ = bench.packet(FIRST, 1, 2, true, b"rest");
    let malformed = error(1, ErrorCode::MALFORMED_REQUEST, Some(LogCause::PacketNotFull));
    assert_eq!(bench.sent(), [malformed]);
    assert_eq!(bench.seen(), []);
}

#[test]
fn a_message_that_can_never_be_whole_is_discarded() {
    let mut bench = bench();
    // The only packet its setup packet allows is not marked last.
    assert_eq!(bench.open(FIRST, 1, 1, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, b"open"));
    assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
    assert!(bench.protocols.tables.incoming.iter().all(Option::is_none));
    // The logical device takes no further packet of it and gives its place back by itself.
    assert_eq!(bench.device.calls, []);
}

#[test]
fn a_request_that_is_too_long_is_answered_also_when_its_first_packet_comes_later() {
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 1, 4, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 2, false, &[0; MAX_PAYLOAD_LENGTH]);
    assert!(bench.protocols.tables.incoming.iter().all(Option::is_none));
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, &[0; 1007]));
    assert_eq!(bench.sent(), [error(1, ErrorCode::REQUEST_TOO_LONG, Some(LogCause::RequestTooLong))]);
}

#[test]
fn a_message_without_a_place_is_discarded() {
    let mut bench = bench();
    for number in [1, 2] {
        bench.message(FIRST, number, LOCK, &request(number, BOOT, 1, b""));
    }
    // Both places of this device have requests that the application executes.
    assert_eq!(requests(&mut bench).len(), 2);
    assert_eq!(bench.open(FIRST, 3, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 3, 2, true, b"rest");
    assert_eq!(bench.causes(), [LogCause::NoRoomForMessage]);
    assert_eq!(bench.device.calls, [Call::Forget { sender: device(FIRST), threshold: 3 }]);
}

#[test]
fn the_reports_about_a_transfer_go_to_the_one_that_sends_it() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    bench.device.data_results.extend([Status::Blocked; 2]);
    respond(&mut bench, asked, b"done");
    let writable = |receiver, number| Event::TransferWritable {
        transfer: outgoing(receiver, number),
        writable_packets: 1,
        next_packet_number: Number::FIRST,
    };
    assert_eq!(bench.event(writable(FIRST, 2)), Handled::ForApplication);
    bench.device.data_results.push_back(Status::Blocked);
    assert_eq!(bench.event(writable(SECOND, 3)), Handled::ForApplication);
    bench.device.data_results.push_back(Status::Blocked);
    assert_eq!(bench.event(writable(FIRST, 1)), Handled::Taken);
    bench.device.data_results.push_back(Status::Blocked);
    assert_eq!(bench.ended(outgoing(SECOND, 2), EndReason::PeerRestarted), Handled::ForApplication);
    assert_eq!(bench.causes(), []);
    assert_eq!(bench.ended(outgoing(FIRST, 1), EndReason::PeerRestarted), Handled::Taken);
    assert_eq!(bench.causes(), [LogCause::NotSent]);
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    // A report about a transfer that has carried its message is not for the application either.
    assert_eq!(bench.event(writable(FIRST, 1)), Handled::Taken);
    assert_eq!(bench.ended(outgoing(FIRST, 1), EndReason::PeerRestarted), Handled::Taken);
    // The numbers begin again in a new group state, and the application may have the first ones.
    bench.device.state.group_state_number += 1;
    assert_eq!(bench.event(writable(FIRST, 1)), Handled::ForApplication);
}

/// Two answers to one device are on their way, and the transfer of the later one ends.
#[test]
fn only_the_message_of_the_transfer_that_ended_is_given_up() {
    let mut bench = bench();
    for number in [1, 2] {
        bench.message(FIRST, number, LOCK, &request(number, BOOT, 1, b"open"));
    }
    let asked = requests(&mut bench);
    bench.device.data_results.extend([Status::Blocked; 8]);
    respond(&mut bench, asked[0], b"first");
    respond(&mut bench, asked[1], b"second");
    assert_eq!(bench.ended(outgoing(FIRST, 2), EndReason::PeerRestarted), Handled::Taken);
    assert_eq!(bench.causes(), [LogCause::NotSent]);
    bench.device.data_results.clear();
    bench.sent();
    bench.protocols.advance(&mut bench.device, NOW);
    let answer = written(|buffer| message::write_response(buffer, exchange_of_peer(1), b"first"));
    assert_eq!(bench.sent(), [answer]);
}

#[test]
fn the_latest_transfers_of_the_protocols_are_known() {
    let mut own = OwnTransfers::default();
    assert!(!own.contains(0) && !own.contains(1));
    for number in [1, 3, 64] {
        own.add(number);
    }
    let known = |own: &OwnTransfers| (0..=130).filter(|number| own.contains(*number)).collect::<Vec<_>>();
    assert_eq!(known(&own), [1, 3, 64]);
    own.add(65);
    assert_eq!(known(&own), [3, 64, 65]);
    own.add(129);
    assert_eq!(known(&own), [129]);
    own.add(u32::MAX);
    assert_eq!(known(&own), []);
    assert!(own.contains(u32::MAX) && !own.contains(u32::MAX - 1));
}

#[test]
fn a_packet_with_the_end_only_makes_a_message_whole() {
    let mut bench = bench();
    let mut whole = request(1, BOOT, 1, &[]);
    whole.resize(MAX_PAYLOAD_LENGTH, 9);
    assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 2, true, &[]);
    let _ = bench.packet(FIRST, 1, 1, false, &whole);
    let events = bench.seen();
    let [Seen::Request { body, .. }] = events.as_slice() else { panic!("{events:?}") };
    assert_eq!(body, &whole[REQUEST_HEADER_LENGTH..]);
}

#[test]
fn an_unknown_requester_without_room_for_a_threshold_is_not_answered() {
    let mut bench = Bench::new(Limits { max_request_sources: 1, ..limits() });
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let first = requests(&mut bench)[0];
    respond(&mut bench, first, b"done");
    bench.sent();
    bench.message(SECOND, 1, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.causes(), [LogCause::NoRoomForSource]);
    assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
    // The threshold protects only the session: in the next one the place is free.
    bench.device.state.boot_count = BOOT + 1;
    bench.message(SECOND, 1, LOCK, &request(1, BOOT + 1, 1, b"open"));
    // The kept response still holds the place of the first one.
    assert_eq!(bench.causes(), [LogCause::NoRoomForSource]);
    let _ = bench.protocols.send_notification(&mut bench.device, NOW, &device(THIRD), LOCK, b"").unwrap();
    let _ = bench.protocols.send_notification(&mut bench.device, NOW, &device(THIRD), LOCK, b"").unwrap();
    let _ = bench.protocols.send_notification(&mut bench.device, NOW, &device(THIRD), LOCK, b"").unwrap();
    bench.device.state.boot_count = BOOT + 2;
    bench.message(SECOND, 2, LOCK, &request(2, BOOT + 2, 1, b"open"));
    assert_eq!(requests(&mut bench).len(), 1);
}

#[test]
fn without_room_for_a_record_the_threshold_refuses_every_copy() {
    let mut bench = Bench::new(Limits { max_request_records: 1, ..limits() });
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let first = requests(&mut bench)[0];
    bench.message(FIRST, 2, LOCK, &request(2, BOOT, 1, b"open"));
    assert_eq!(bench.sent(), [error(2, ErrorCode::BUSY, Some(LogCause::NoRoomForRequest))]);
    respond(&mut bench, first, b"done");
    bench.sent();
    bench.message(FIRST, 3, LOCK, &request(2, BOOT, 1, b"open"));
    assert_eq!(bench.sent(), [error(2, ErrorCode::OUTCOME_UNKNOWN, Some(LogCause::OldRequest))]);
    assert_eq!(bench.seen(), []);
}

#[test]
fn the_record_of_a_request_that_is_being_executed_is_not_forgotten() {
    let mut bench = Bench::new(Limits { max_request_records: 2, ..limits() });
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let slow = requests(&mut bench)[0];
    for number in 2..6 {
        bench.message(FIRST, number, LOCK, &request(number, BOOT, 1, b"open"));
        let quick = requests(&mut bench)[0];
        respond(&mut bench, quick, b"done");
    }
    // The threshold is above it by now.
    bench.causes();
    bench.message(FIRST, 6, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.causes(), [LogCause::AlreadyExecuting]);
    bench.sent();
    respond(&mut bench, slow, b"done");
    assert_eq!(bench.sent().len(), 1);
}

#[test]
fn one_device_does_not_push_out_what_is_remembered_for_another() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let request_of_first = requests(&mut bench)[0];
    respond(&mut bench, request_of_first, b"done");
    for number in 1..9 {
        bench.message(SECOND, number, LOCK, &request(number, BOOT, 1, b"open"));
        let quick = requests(&mut bench)[0];
        respond(&mut bench, quick, b"done");
    }
    bench.sent();
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 1, b"open"));
    // Its response went for want of places, but that it was executed is still known.
    assert_eq!(bench.sent(), [error(1, ErrorCode::RESPONSE_NOT_KEPT, Some(LogCause::ResponseNotKept))]);
}

#[test]
fn of_as_many_records_the_one_of_the_asking_device_goes_first() {
    let mut bench = bench();
    // One record of each of three devices fills the table.
    for sender in [FIRST, SECOND, THIRD] {
        bench.message(sender, 1, LOCK, &request(1, BOOT, 1, b"open"));
        let asked = requests(&mut bench)[0];
        respond(&mut bench, asked, b"done");
    }
    bench.message(SECOND, 2, LOCK, &request(2, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    respond(&mut bench, asked, b"done");
    bench.sent();
    let known = error(1, ErrorCode::RESPONSE_NOT_KEPT, Some(LogCause::ResponseNotKept));
    let forgotten = error(1, ErrorCode::OUTCOME_UNKNOWN, Some(LogCause::OldRequest));
    for (sender, answer) in [(FIRST, known), (SECOND, forgotten)] {
        bench.message(sender, 3, LOCK, &request(1, BOOT, 1, b"open"));
        assert_eq!(bench.sent(), [answer]);
    }
}

#[test]
fn one_device_does_not_take_the_places_of_the_others() {
    let mut bench = bench();
    // The second packets never come.
    for number in 1..6 {
        assert_eq!(bench.open(FIRST, number, 2, LOCK), Handled::Taken);
        let _ = bench.packet(FIRST, number, 1, false, &request(number, BOOT, 1, &[0; 1007]));
    }
    assert_eq!(bench.causes(), [LogCause::MessageGivenUp; 3]);
    bench.message(SECOND, 1, LOCK, &request(1, BOOT, 1, b"open"));
    bench.message(THIRD, 1, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(requests(&mut bench).len(), 2);
    assert_eq!(bench.causes(), [LogCause::MessageGivenUp]);
}

#[test]
fn the_log_names_the_message_that_was_given_up() {
    let mut bench = bench();
    assert_eq!(bench.open(SECOND, 1, 2, FILES), Handled::ForApplication);
    for number in 1..=3 {
        assert_eq!(bench.open(FIRST, number, 2, LOCK), Handled::Taken);
        let _ = bench.packet(FIRST, number, 1, false, &request(number, BOOT, 1, &[0; 1007]));
    }
    let record = bench.protocols.poll_log().unwrap();
    assert_eq!((record.cause, record.device, record.protocol), (LogCause::MessageGivenUp, device(FIRST), LOCK));
}

#[test]
fn an_error_carries_its_cause_in_debug_mode_only() {
    let mut bench = bench();
    bench.protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    bench.message(FIRST, 1, MIXED, &request(1, BOOT, 1, b"?"));
    assert_eq!(bench.sent(), [error(1, ErrorCode::MALFORMED_REQUEST, None)]);
    bench.protocols.set_diagnostics_mode(DiagnosticsMode::Debug);
    bench.message(FIRST, 2, MIXED, &request(1, BOOT, 1, b"?"));
    assert_eq!(bench.sent(), [error(1, ErrorCode::MALFORMED_REQUEST, Some(LogCause::ModeNotTold))]);
    assert_eq!(bench.causes(), [LogCause::ModeNotTold; 2]);
}

/// An error that is kept, or that waits, leaves its cause behind with the debug mode
/// (`application-protocols.md` 9.6).
#[test]
fn a_kept_error_loses_its_cause_in_release_mode() {
    let mut bench = bench();
    let too_long = request(1, BOOT, 1, b"open");
    assert_eq!(bench.open(FIRST, 1, 3, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &too_long);
    assert_eq!(bench.sent(), [error(1, ErrorCode::REQUEST_TOO_LONG, Some(LogCause::RequestTooLong))]);
    bench.peer(FIRST).ready = false;
    bench.message(FIRST, 2, MIXED, &request(2, BOOT, 1, b"?"));
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    bench.peer(FIRST).ready = true;

    bench.protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    assert!(!bench.protocols.tables.outgoing_messages.windows(4).any(|bytes| bytes == b"long"));
    assert_eq!(bench.open(FIRST, 3, 3, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 3, 1, false, &too_long);
    let mut sent = bench.sent();
    sent.sort();
    let errors = [(1, ErrorCode::REQUEST_TOO_LONG), (2, ErrorCode::MALFORMED_REQUEST)];
    assert_eq!(sent, errors.map(|(number, code)| error(number, code, None)));
}

#[test]
fn a_kept_response_stays_whole_in_release_mode() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    respond(&mut bench, asked, b"done");
    let response = bench.sent();
    bench.protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.sent(), response);
}

/// The function that tells the mode of a request gets what the sender sent in packet 1 and nothing
/// else, also when the packet was not full.
#[test]
fn the_mode_is_told_from_the_bytes_that_were_sent() {
    let mut bench = bench();
    let tell = |body: &[u8]| {
        assert_eq!(body, b"short");
        Some(RequestMode::AtMostOnce)
    };
    let form = RequestResponse {
        longest_request: 2,
        longest_response: 1,
        modes: RequestModes::ByBody(Box::leak(Box::new(tell))),
        notifications: Notifications::NotTaken,
    };
    let definition =
        ProtocolDefinition { number: MIXED, private_name: "com.example.mixed", form: Form::RequestResponse(form) };
    bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    assert_eq!(bench.open(FIRST, 1, 2, MIXED), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, b"short"));
    let _ = bench.packet(FIRST, 1, 2, true, b"rest");
    assert_eq!(bench.sent(), [error(1, ErrorCode::MALFORMED_REQUEST, Some(LogCause::PacketNotFull))]);
}

#[test]
fn nothing_answers_a_message_of_an_unknown_kind_or_an_answer() {
    let mut bench = bench();
    for (number, kind) in [(1, 0), (2, 5), (3, 2), (4, 3)] {
        let mut message = request(1, BOOT, 1, b"open");
        message[0] = kind;
        bench.message(FIRST, number, LOCK, &message);
    }
    let unreadable = LogCause::UnreadableMessage;
    assert_eq!(bench.causes(), [unreadable, unreadable, LogCause::NoSuchExchange, LogCause::NoSuchExchange]);
    assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
}

#[test]
fn a_notification_a_protocol_does_not_define_or_that_is_too_long_is_discarded() {
    let mut bench = bench();
    bench.message(FIRST, 1, ECHO, &notification(1, b"data"));
    assert_eq!(bench.open(FIRST, 2, 2, MIXED), Handled::Taken);
    let _ = bench.packet(FIRST, 2, 1, false, &notification(2, &[0; 1015]));
    assert_eq!(bench.causes(), [LogCause::NotificationNotTaken, LogCause::NotificationTooLong]);
    assert_eq!((bench.sent(), bench.seen()), (vec![], vec![]));
}

#[test]
fn a_notification_below_the_threshold_counts_as_taken() {
    let mut bench = Bench::new(Limits { max_request_records: 1, ..limits() });
    for number in [5, 6] {
        bench.message(FIRST, number, LOCK, &notification(number, b"opened"));
        assert_eq!(bench.seen().len(), 1);
    }
    bench.message(FIRST, 7, LOCK, &notification(4, b"opened"));
    assert_eq!(bench.causes(), [LogCause::NotificationTakenBefore]);
    assert_eq!(bench.seen(), []);
    // Requests have a memory of their own.
    bench.message(FIRST, 8, LOCK, &request(3, BOOT, 1, b"open"));
    assert_eq!(requests(&mut bench).len(), 1);
}

/// A new session of this device refuses the requests made for the earlier one by their boot count, and
/// a notification names no session of its receiver.
#[test]
fn a_new_session_forgets_the_threshold_of_requests_and_keeps_that_of_notifications() {
    let mut bench = Bench::new(Limits { max_request_records: 1, ..limits() });
    for number in [5, 6] {
        bench.message(FIRST, number, LOCK, &notification(number, b"opened"));
        bench.message(SECOND, number, LOCK, &request(number, BOOT, 1, b"open"));
        for asked in requests_after_notifications(&mut bench) {
            respond(&mut bench, asked, b"done");
        }
    }
    bench.device.state.boot_count = BOOT + 1;
    bench.causes();
    bench.message(FIRST, 7, LOCK, &notification(4, b"opened"));
    assert_eq!(bench.causes(), [LogCause::NotificationTakenBefore]);
    assert_eq!(bench.seen(), []);
    bench.message(SECOND, 7, LOCK, &request(4, BOOT + 1, 1, b"open"));
    assert_eq!(requests(&mut bench).len(), 1);
}

/// The answer to a request that may be executed again is sent and forgotten.
#[test]
fn answers_that_nobody_asks_for_again_leave_the_kept_ones_in_place() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    respond(&mut bench, asked, b"done");
    let kept = bench.sent();
    for number in 2..10 {
        bench.message(FIRST, number, ECHO, &request(number, BOOT, 1, b"data"));
    }
    assert_eq!(bench.sent().len(), 8);
    bench.message(FIRST, 10, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.sent(), kept);
}

#[test]
fn a_device_that_left_the_group_gives_its_place_back() {
    let mut bench = Bench::new(Limits { max_request_sources: 1, max_request_records: 1, ..limits() });
    for number in [1, 2] {
        bench.message(FIRST, number, LOCK, &notification(number, b""));
        assert_eq!(bench.seen().len(), 1);
    }
    bench.message(SECOND, 1, LOCK, &notification(1, b""));
    assert_eq!(bench.seen(), []);
    let held = bench.protocols.forget_device(&bench.device, &device(FIRST));
    assert_eq!(held, Err(Refusal::InvalidArgument));
    bench.device.peers.remove(0);
    assert_eq!(bench.protocols.forget_device(&bench.device, &device(FIRST)), Ok(()));
    bench.message(SECOND, 2, LOCK, &notification(1, b""));
    assert_eq!(bench.seen().len(), 1);
}

#[test]
fn a_device_that_left_the_group_leaves_the_records_of_others() {
    let mut bench = bench();
    for sender in [FIRST, SECOND] {
        bench.message(sender, 1, LOCK, &notification(1, b""));
        assert_eq!(bench.seen().len(), 1);
    }
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    respond(&mut bench, asked, b"done");
    let left = bench.device.peers.remove(0);
    bench.protocols.forget_device(&bench.device, &left.0).unwrap();
    bench.device.peers.insert(0, left);
    bench.message(SECOND, 2, LOCK, &notification(1, b""));
    assert_eq!(bench.seen(), []);
    bench.message(FIRST, 3, LOCK, &notification(1, b""));
    assert_eq!(bench.seen().len(), 1);
    // A request that was executed stays one that was executed.
    bench.message(FIRST, 4, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.seen(), []);
}

#[test]
fn an_answer_waits_until_the_requester_can_take_it() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    bench.peer(FIRST).ready = false;
    respond(&mut bench, asked, b"done");
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    bench.peer(FIRST).ready = true;
    bench.device.open_results.push_back(Status::Capacity);
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    bench.device.data_results.push_back(Status::Blocked);
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.sent().len(), 1);
    assert_eq!(bench.causes(), []);
}

#[test]
fn answers_to_a_device_without_a_session_give_way() {
    let mut bench = bench();
    bench.peer(FIRST).ready = false;
    for number in 1..=3 {
        bench.message(FIRST, number, ECHO, &request(number, BOOT, 1, b"data"));
    }
    // The first device can still come to take its answers.
    bench.message(SECOND, 1, ECHO, &request(1, BOOT, 1, b"data"));
    assert_eq!(bench.causes(), [LogCause::NoRoomForAnswer]);
    let first = bench.device.peers.remove(0);
    bench.message(SECOND, 2, ECHO, &request(1, BOOT, 1, b"data"));
    assert_eq!((bench.causes(), bench.sent().len()), (vec![], 1));
    // The oldest gave way.
    bench.device.peers.insert(0, first);
    bench.peer(FIRST).ready = true;
    bench.protocols.advance(&mut bench.device, NOW);
    let answers = bench.sent();
    let numbers: Vec<_> = answers.iter().map(|answer| answer[8]).collect();
    assert_eq!(numbers, [2, 3]);
}

#[test]
fn a_notification_is_as_long_as_the_memory_allows() {
    let mut bench = bench();
    let mut body = vec![0; 3 * MAX_PAYLOAD_LENGTH - EXCHANGE_HEADER_LENGTH + 1];
    let first = device(FIRST);
    let refused = bench.protocols.send_notification(&mut bench.device, NOW, &first, LOCK, &body);
    assert_eq!(refused, Err(Refusal::TooLong));
    body.pop();
    assert!(bench.protocols.send_notification(&mut bench.device, NOW, &first, LOCK, &body).is_ok());
    assert_eq!(bench.sent().len(), 3);
    for protocol in [ECHO, TRANSFER_RECEIPT, FILES, 9] {
        let refused = bench.protocols.send_notification(&mut bench.device, NOW, &first, protocol, b"");
        assert_eq!(refused, Err(Refusal::UnknownProtocol));
    }
}

#[test]
fn an_answer_that_is_not_permitted_any_more_is_given_up_but_kept() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 1, b"open"));
    let asked = requests(&mut bench)[0];
    bench.device.open_results.push_back(Status::NotPermitted);
    respond(&mut bench, asked, b"done");
    assert_eq!(bench.causes(), [LogCause::NotSent]);
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 1, b"open"));
    assert_eq!(bench.sent().len(), 1);
}

#[test]
fn packets_of_an_answer_do_not_go_into_a_later_transfer_with_its_number() {
    let mut bench = bench();
    bench.message(FIRST, 1, LOCK, &request(1, BOOT, 3, b"open"));
    let asked = requests(&mut bench)[0];
    bench.device.data_results.push_back(Status::Blocked);
    respond(&mut bench, asked, &[1; 2000]);
    // A new group state: every transfer ended, and the numbers begin again.
    bench.device.state.group_state_number += 1;
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    assert_eq!(bench.causes(), [LogCause::NotSent]);
    // The late report of the end says nothing about what is sent since.
    bench.message(FIRST, 1, ECHO, &request(2, BOOT, 1, b"data"));
    assert_eq!(bench.ended(outgoing(FIRST, 1), EndReason::GroupStateChanged), Handled::ForApplication);
    bench.message(FIRST, 2, LOCK, &request(1, BOOT, 3, b"open"));
    assert_eq!(bench.sent().len(), 3);
}

#[test]
fn a_discarded_message_is_forgotten_unless_an_earlier_transfer_is_wanted() {
    let mut bench = bench();
    // An application reads the transfer 1 itself; it goes on.
    assert_eq!(bench.open(FIRST, 1, 8, FILES), Handled::ForApplication);
    assert_eq!(bench.open(FIRST, 2, 3, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 2, 1, false, &request(1, BOOT, 1, &[0; 1007]));
    assert_eq!(bench.forgets(), []);
    // A transfer of another device does not matter.
    assert_eq!(bench.open(SECOND, 1, 3, LOCK), Handled::Taken);
    let _ = bench.packet(SECOND, 1, 1, false, &request(1, BOOT, 1, &[0; 1007]));
    assert_eq!(bench.forgets(), [Call::Forget { sender: device(SECOND), threshold: 1 }]);
    assert_eq!(bench.packet(FIRST, 1, 1, true, b"file"), Handled::ForApplication);
    assert_eq!(bench.forgets(), [Call::Forget { sender: device(FIRST), threshold: 2 }]);
    // The logical device is told once.
    assert_eq!(bench.ended(incoming(FIRST, 2), EndReason::Forgotten), Handled::Taken);
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.forgets(), []);
}

#[test]
fn a_whole_message_is_left_to_the_logical_device() {
    let mut bench = bench();
    bench.message(FIRST, 1, ECHO, &request(1, BOOT, 1, b"data"));
    assert!(!bench.device.calls.iter().any(|call| matches!(call, Call::Forget { .. })));
}

#[test]
fn a_transfer_with_the_number_of_an_open_one_replaces_it() {
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 2, true, b"old");
    // The requester began a new session; the end of the old transfer is reported late.
    assert_eq!(bench.open(FIRST, 1, 2, LOCK), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(1, BOOT, 1, &[0; 1007]));
    assert_eq!(bench.ended(incoming(FIRST, 1), EndReason::PeerRestarted), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 2, true, b"new");
    let events = bench.seen();
    let [Seen::Request { body, .. }] = events.as_slice() else { panic!("{events:?}") };
    assert!(body.ends_with(b"new"));
}

#[test]
fn the_log_drops_the_oldest_records() {
    let mut bench = Bench::new(Limits { max_log_records: 2, ..limits() });
    for number in 1..6 {
        bench.message(FIRST, number, ECHO, &notification(number, b""));
    }
    let first = bench.protocols.poll_log().unwrap();
    assert_eq!((first.dropped_before, first.exchange), (3, Some(exchange_of_peer(4))));
    let text = first.to_string();
    assert!(text.starts_with("protocol without notifications; protocol 0x0001, device 0101"), "{text}");
    bench.message(FIRST, 6, ECHO, &notification(6, b""));
    let rest: Vec<_> = core::iter::from_fn(|| bench.protocols.poll_log()).map(|record| record.exchange).collect();
    assert_eq!(rest, [Some(exchange_of_peer(5)), Some(exchange_of_peer(6))]);
}
