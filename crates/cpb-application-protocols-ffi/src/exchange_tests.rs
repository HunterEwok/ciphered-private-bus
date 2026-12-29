// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Exchanges between two devices of a group through the exported functions alone.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each call of an exported function passes the pointers of the test")]

use core::ptr::{null, null_mut};

use cpb::codec::{MAX_PAYLOAD_LENGTH, Number};
use cpb::device::events::{EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_TRANSFER_OPENED, Event};
use cpb::device::log::KeyReference;
use cpb::device::names::DiagnosticsMode;
use cpb::device::transfers::RECEIVE_LIMIT_ENTRIES;
use cpb::status::Status;
use cpb_application_protocols::{DEVICE_DESCRIPTION, ECHO, ErrorCode, LogicalDevice, TRANSFER_RECEIPT};
use cpb_ffi::core_api::{
    EventFields, EventPacketAccepted, KeyReferenceFields, LentBytes, TransferFields, cpb_core_wipe,
};
use cpb_ffi::transfer_api::cpb_core_send_data;

use crate::ProtocolsStatus;
use crate::argument_tests::{
    a_structure_of_a_later_version_keeps_the_bytes_that_are_not_known, the_pointers_of_a_request_are_checked,
};
use crate::core_device::{CoreDevice, CoreLimits, EventPayload, read_event};
use crate::device_tests::*;
use crate::exchange_api::*;
use crate::setup_api::*;
use crate::standard_api::*;
use crate::status::Failure;
use crate::structures::*;
use crate::tests::enumerated;

const NO_EXCHANGE: ExchangeIdFields = ExchangeIdFields { boot_count: 0, exchange_number: 0 };
/// The first of the protocol numbers that no definition of the tests has.
const FIRST_UNUSED: u16 = 0xF100;
/// A device that is not in the group.
static STRANGER: KeyReferenceFields = KeyReferenceFields { length: 32, bytes: [7; 64] };
const NOTHING: LentBytes = LentBytes { bytes: null(), length: 0 };
/// The time a message takes there and back in a test of Echo, in milliseconds.
const ROUND_TRIP: u64 = 25;

/// The same exchange.
fn same(first: ExchangeIdFields, second: ExchangeIdFields) -> bool {
    (first.boot_count, first.exchange_number) == (second.boot_count, second.exchange_number)
}

/// The phone sends a request to the lamp.
fn ask(network: &Network, protocol: u16, body: &[u8]) -> ExchangeIdFields {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut exchange = NO_EXCHANGE;
    let (length, limit) = (body.len(), RESPONSE_PACKETS);
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe {
        cpb_protocols_send_request(
            protocols,
            core,
            now,
            &raw const lamp,
            protocol,
            limit,
            body.as_ptr(),
            length,
            &raw mut exchange,
        )
    });
    exchange
}

/// The request that the lamp has to execute, with its body.
fn request_at_lamp(network: &Network) -> (RequestFields, Vec<u8>) {
    let event = network.devices[LAMP].event();
    assert_eq!(event.kind, enumerated("CPB_PROTOCOLS_EVENT_REQUEST"));
    assert!(same_device(&event.device, &network.devices[PHONE].reference));
    // SAFETY: the kind names the member.
    let request = unsafe { event.detail.request };
    (request, bytes_of(request.body))
}

fn respond(network: &Network, request: u64, body: &[u8]) -> bool {
    let (protocols, core, _, now) = network.at(LAMP);
    let mut taken = false;
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe {
        cpb_protocols_send_response(protocols, core, now, request, body.as_ptr(), body.len(), &raw mut taken)
    });
    taken
}

/// How the exchange of the phone ended.
fn outcome(network: &Network, protocol: u16, exchange: ExchangeIdFields, name: &str) -> ExchangeEndedFields {
    let event = network.devices[PHONE].event();
    assert_eq!(event.kind, enumerated("CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED"));
    assert_eq!(usize::try_from(event.struct_size).unwrap(), size_of::<ProtocolsEventFields>());
    assert!(same_device(&event.device, &network.devices[LAMP].reference));
    assert_eq!(event.protocol, protocol);
    assert!(same(event.exchange, exchange));
    // SAFETY: the kind names the member.
    let ended = unsafe { event.detail.exchange_ended };
    assert_eq!(ended.outcome, enumerated(&format!("CPB_EXCHANGE_OUTCOME_{name}")));
    ended
}

/// The exchanges that need no new session. Each runs on devices of its own and, in another test, after
/// the others on the same devices.
macro_rules! exchanges {
    ($($exchange:ident),* $(,)?) => {
        mod on_devices_of_their_own {
            use super::*;

            $(
                #[test]
                #[cfg_attr(miri, ignore = "the test of all exchanges on the same devices runs it under Miri")]
                fn $exchange() {
                    super::$exchange(&mut Network::new());
                }
            )*
        }

        #[test]
        fn every_exchange_after_the_others_on_the_same_devices() {
            let mut network = Network::new();
            $(
                $exchange(&mut network);
                network.forget_what_was_told();
            )*
        }
    };
}

exchanges! {
    a_request_is_executed_once_and_its_response_comes_back,
    a_request_repeated_while_it_is_executed_is_not_executed_again,
    a_repeated_request_brings_the_kept_response,
    an_error_brings_its_cause_in_debug_mode_only,
    the_function_of_the_application_tells_the_mode,
    a_response_longer_than_the_requester_takes_is_answered_with_an_error,
    notifications_are_taken_as_the_definition_says,
    echo_measures_the_round_trip,
    a_device_describes_itself_when_asked,
    a_device_describes_itself_unasked,
    a_receipt_tells_how_far_a_transfer_came,
    a_receipt_tells_of_a_notification_and_of_a_discarded_transfer,
    only_a_device_without_a_session_is_forgotten,
    a_device_outside_the_group_has_no_session,
    protocols_made_during_a_session_wait_for_the_next,
    a_refusal_of_the_core_is_passed_on,
    a_structure_of_a_later_version_keeps_the_bytes_that_are_not_known,
    the_pointers_of_a_request_are_checked,
}

fn a_request_is_executed_once_and_its_response_comes_back(network: &mut Network) {
    let exchange = ask(network, LOCK, b"open");
    let mut message = NOTHING;
    // SAFETY: the handle is live and the pointers are to values of the test.
    ok(unsafe {
        let phone = network.devices[PHONE].protocols;
        cpb_protocols_get_request_message(phone, &raw const exchange, &raw mut message)
    });
    assert!(bytes_of(message).ends_with(b"open"));
    network.run();

    let (request, body) = request_at_lamp(network);
    assert_eq!((request.mode, body.as_slice()), (enumerated("CPB_REQUEST_MODE_AT_MOST_ONCE"), &b"open"[..]));
    assert_eq!(request.max_response_length, RESPONSE_PACKETS);
    let mut held = NOTHING;
    // SAFETY: as above.
    ok(unsafe { cpb_protocols_get_request_body(network.devices[LAMP].protocols, request.request, &raw mut held) });
    assert_eq!(bytes_of(held), b"open");
    assert!(respond(network, request.request, b"opened"));
    network.run();
    let ended = outcome(network, LOCK, exchange, "RESPONSE");
    assert_eq!(bytes_of(ended.response), b"opened");
    assert_eq!(ended.cause.kind, enumerated("CPB_EXCHANGE_CAUSE_NONE"));
    for device in &network.devices {
        device.has_no_event();
        assert!(device.for_application.is_empty());
    }
}

/// The phone sends another copy of its request, the one of the number `copy`.
fn repeat(network: &Network, exchange: ExchangeIdFields, copy: u32) {
    let mut copies = 0;
    let (protocols, core, _, now) = network.at(PHONE);
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe { cpb_protocols_repeat_request(protocols, core, now, &raw const exchange, &raw mut copies) });
    assert_eq!(copies, copy);
}

fn a_request_repeated_while_it_is_executed_is_not_executed_again(network: &mut Network) {
    let exchange = ask(network, LOCK, b"open");
    network.run();
    let (request, _) = request_at_lamp(network);
    repeat(network, exchange, 2);
    network.run();
    network.devices[LAMP].has_no_event();
    let logged = network.devices[LAMP].log();
    let [record] = logged.as_slice() else { panic!("one record expected: {logged:?}") };
    assert_eq!(record.cause, enumerated("CPB_PROTOCOLS_LOG_ALREADY_EXECUTING"));
    assert_eq!((record.protocol, record.exchange_known, record.time), (LOCK, true, network.now));
    assert!(same(record.exchange, exchange) && same_device(&record.device, &network.devices[PHONE].reference));
    assert_eq!((record.error_code, record.core_status, record.dropped_before), (0, 0, 0));
    respond(network, request.request, b"opened");
    network.run();
    assert_eq!(bytes_of(outcome(network, LOCK, exchange, "RESPONSE").response), b"opened");
}

fn a_repeated_request_brings_the_kept_response(network: &mut Network) {
    let exchange = ask(network, LOCK, b"open");
    network.run();
    let (request, _) = request_at_lamp(network);
    assert!(respond(network, request.request, b"opened"));
    assert!(network.lose_messages_of(LAMP) > 0, "the response is on its way");
    network.run();
    network.devices[PHONE].has_no_event();
    repeat(network, exchange, 2);
    network.run();
    network.devices[LAMP].has_no_event();
    assert_eq!(bytes_of(outcome(network, LOCK, exchange, "RESPONSE").response), b"opened");
}

fn an_error_brings_its_cause_in_debug_mode_only(network: &mut Network) {
    for (mode, cause) in [(DiagnosticsMode::Debug, "the bolt is stuck"), (DiagnosticsMode::Release, "")] {
        let exchange = ask(network, LOCK, b"open");
        network.run();
        let (request, _) = request_at_lamp(network);
        let (protocols, core, _, now) = network.at(LAMP);
        let failed = ErrorCode::EXECUTION_FAILED.value();
        // SAFETY: the handles are live and the text is static.
        unsafe {
            ok(cpb_protocols_set_diagnostics_mode(protocols, mode.value()));
            let text = c"the bolt is stuck".as_ptr();
            let reserved = cpb_protocols_send_error(protocols, core, now, request.request, 0, text);
            check(reserved, ProtocolsStatus::InvalidArgument);
            ok(cpb_protocols_send_error(protocols, core, now, request.request, failed, text));
            let again = cpb_protocols_send_error(protocols, core, now, request.request, failed, null());
            check(again, ProtocolsStatus::NotHeld);
        }
        network.run();
        let ended = outcome(network, LOCK, exchange, "ERROR");
        assert_eq!((ended.error_code, text_of(ended.diagnostic).as_str()), (failed, cause));
        assert_eq!(ended.execution, enumerated("CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED"));
    }
}

fn the_function_of_the_application_tells_the_mode(network: &mut Network) {
    for (first, mode) in [(READ, "IDEMPOTENT"), (WRITE, "AT_MOST_ONCE")] {
        let exchange = ask(network, MIXED, &[first, 0]);
        network.run();
        let (request, _) = request_at_lamp(network);
        assert_eq!(request.mode, enumerated(&format!("CPB_REQUEST_MODE_{mode}")));
        assert!(respond(network, request.request, &[]));
        network.run();
        outcome(network, MIXED, exchange, "RESPONSE");
    }
    let exchange = ask(network, MIXED, &[]);
    network.run();
    outcome(network, MIXED, exchange, "ERROR");
    let logged = network.devices[LAMP].log();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].cause, enumerated("CPB_PROTOCOLS_LOG_MODE_NOT_TOLD"));
}

fn a_response_longer_than_the_requester_takes_is_answered_with_an_error(network: &mut Network) {
    let exchange = ask(network, LOCK, b"open");
    network.run();
    let (request, _) = request_at_lamp(network);
    assert!(!respond(network, request.request, &[0; 4_000]));
    network.run();
    let ended = outcome(network, LOCK, exchange, "ERROR");
    assert_eq!(ended.error_code, ErrorCode::RESPONSE_TOO_LONG.value());
    assert_eq!(ended.execution, enumerated("CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED"));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own or a new session take many minutes under Miri; the exchanges run there on one \
              pair of devices, and c/link_check.c under ASan and UBSan"
)]
fn an_exchange_without_an_answer_ends_and_is_resumed_in_a_later_session() {
    let mut network = Network::new();
    let exchange = ask(&network, LOCK, b"open");
    let mut message = NOTHING;
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut unknown: UnknownFields = empty();
    // SAFETY: the handles are live and the pointers are to values of the test.
    let stored = unsafe {
        ok(cpb_protocols_get_request_message(protocols, &raw const exchange, &raw mut message));
        let stored = bytes_of(message);
        ok(cpb_protocols_stop_waiting(protocols, core, now, &raw const exchange, &raw mut unknown));
        stored
    };
    assert_eq!((unknown.copies, unknown.cause.kind), (1, enumerated("CPB_EXCHANGE_CAUSE_NONE")));
    network.run();
    let (request, _) = request_at_lamp(&network);
    respond(&network, request.request, b"opened");
    network.run();
    network.devices[PHONE].has_no_event();

    network.restart_session(PHONE);
    let (protocols, core, _, now) = network.at(PHONE);
    let mut resumed = NO_EXCHANGE;
    // SAFETY: as above.
    ok(unsafe {
        cpb_protocols_resume_request(
            protocols,
            core,
            now,
            &raw const lamp,
            LOCK,
            stored.as_ptr(),
            stored.len(),
            &raw mut resumed,
        )
    });
    assert!(same(resumed, exchange));
    network.run();
    network.devices[LAMP].has_no_event();
    assert_eq!(bytes_of(outcome(&network, LOCK, exchange, "RESPONSE").response), b"opened");
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own or a new session take many minutes under Miri; the exchanges run there on one \
              pair of devices, and c/link_check.c under ASan and UBSan"
)]
fn a_new_session_of_the_responder_is_the_cause_of_an_unknown_outcome() {
    let mut network = Network::new();
    let exchange = ask(&network, LOCK, b"open");
    network.run();
    network.restart_session(LAMP);
    let (protocols, core, _, now) = network.at(PHONE);
    let mut unknown: UnknownFields = empty();
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe { cpb_protocols_stop_waiting(protocols, core, now, &raw const exchange, &raw mut unknown) });
    assert_eq!(unknown.cause.kind, enumerated("CPB_EXCHANGE_CAUSE_PEER_RESTARTED"));
}

fn notifications_are_taken_as_the_definition_says(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let (mut notification, body) = (NO_EXCHANGE, b"opened");
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        let (receiver, sent) = (&raw const lamp, &raw mut notification);
        ok(cpb_protocols_send_notification(protocols, core, now, receiver, LOCK, body.as_ptr(), body.len(), sent));
        network.run();
        ok(cpb_protocols_repeat_notification(protocols, core, now, &raw const notification));
    }
    network.run();
    let event = network.devices[LAMP].event();
    assert_eq!(event.kind, enumerated("CPB_PROTOCOLS_EVENT_NOTIFICATION"));
    assert!(same(event.exchange, notification));
    assert!(same_device(&event.device, &network.devices[PHONE].reference));
    // SAFETY: the kind names the member.
    assert_eq!((event.protocol, bytes_of(unsafe { event.detail.notification.body })), (LOCK, body.to_vec()));
    // The copy is not taken again.
    network.devices[LAMP].has_no_event();
}

fn echo_measures_the_round_trip(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let (mut exchange, data) = (NO_EXCHANGE, b"probe");
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe {
        let ended = &raw mut exchange;
        cpb_protocols_send_echo(protocols, core, now, &raw const lamp, data.as_ptr(), data.len(), ended)
    });
    network.now = network.now.checked_add(ROUND_TRIP).unwrap();
    network.run();
    let ended = outcome(network, ECHO, exchange, "ECHO");
    assert_eq!((ended.round_trip_time_known, ended.round_trip_time), (true, ROUND_TRIP));
    // The fields of the other outcomes are zero, whatever the structure held.
    assert_eq!((ended.receipt, ended.error_code, ended.execution, ended.description.entry_count), (0, 0, 0, 0));
    assert!(bytes_of(ended.response).is_empty() && bytes_of(ended.diagnostic).is_empty());
    assert_eq!((ended.cause.kind, ended.cause.end_reason, ended.cause.core_status), (0, 0, 0));
}

/// The entries of a description: the number, the longest transfer and the name of each.
fn entries(description: &DescriptionFields) -> Vec<(u16, u32, String)> {
    let mut entries = Vec::new();
    for position in 0..description.entry_count {
        // SAFETY: the event that lends the description is the last call on the protocols.
        let entry: EntryFields =
            polled(|entry| unsafe { cpb_get_protocol_entry(&raw const *description, position, entry) }).unwrap();
        entries.push((entry.number, entry.max_transfer_length, text_of(entry.private_name)));
    }
    let mut entry: EntryFields = empty();
    // SAFETY: as above.
    let past = unsafe { cpb_get_protocol_entry(&raw const *description, description.entry_count, &raw mut entry) };
    check(past, ProtocolsStatus::Empty);
    entries
}

fn request_description(network: &Network, asked: &[u16]) -> ExchangeIdFields {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut exchange = NO_EXCHANGE;
    let (count, limit) = (asked.len(), RESPONSE_PACKETS);
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe {
        cpb_protocols_request_description(
            protocols,
            core,
            now,
            &raw const lamp,
            limit,
            asked.as_ptr(),
            count,
            &raw mut exchange,
        )
    });
    exchange
}

/// Gives the device texts for its description that are not UTF-8, each of which it refuses.
fn refuse_texts_that_are_not_utf_8(network: &mut Network) {
    let (lamp, ..) = network.at(LAMP);
    let (wrong, other) = (c"\xC3".as_ptr(), c"other".as_ptr());
    let invalid = |status| assert_eq!(status, ProtocolsStatus::InvalidArgument.value());
    // SAFETY: the handle is live and the texts are static.
    unsafe {
        invalid(cpb_protocols_set_description_texts(lamp, wrong, other, other));
        invalid(cpb_protocols_set_description_texts(lamp, other, wrong, other));
        invalid(cpb_protocols_set_description_texts(lamp, other, other, wrong));
        invalid(cpb_protocols_set_device_kind(lamp, 1, wrong, other));
        invalid(cpb_protocols_set_device_kind(lamp, 1, other, wrong));
    }
}

fn a_device_describes_itself_when_asked(network: &mut Network) {
    // The description below is the one set before.
    refuse_texts_that_are_not_utf_8(network);
    let exchange = request_description(network, &[]);
    network.run();
    let description = outcome(network, DEVICE_DESCRIPTION, exchange, "DESCRIPTION").description;
    let texts = [description.manufacturer, description.model, description.software_version].map(text_of);
    assert_eq!(texts, ["Example Ltd", "Lamp 3", ""]);
    assert_eq!(description.appearance, DESK_LIGHT);
    assert_eq!([description.os_name, description.os_version].map(text_of), ["linux", "6.12"]);
    let listed = entries(&description);
    let numbers: Vec<_> = listed.iter().map(|(number, _, _)| *number).collect();
    assert_eq!(numbers, [ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT, LOCK, MIXED, FILES]);
    assert_eq!(listed[3], (LOCK, 3, "com.example.lock".to_owned()));
    assert_eq!(listed[0].2, "");

    let (lamp, _, phone, _) = network.at(LAMP);
    // SAFETY: the handle is live and the pointer is to a value of the test.
    ok(unsafe { cpb_protocols_set_taken_from(lamp, LOCK, &raw const phone, false) });
    let exchange = request_description(network, &[LOCK, FILES]);
    network.run();
    let description = outcome(network, DEVICE_DESCRIPTION, exchange, "DESCRIPTION").description;
    assert_eq!(entries(&description).iter().map(|entry| entry.0).collect::<Vec<_>>(), [FILES]);
    // SAFETY: as above.
    ok(unsafe { cpb_protocols_set_taken_from(lamp, LOCK, &raw const phone, true) });
}

fn a_device_describes_itself_unasked(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut notification = NO_EXCHANGE;
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe { cpb_protocols_send_description(protocols, core, now, &raw const lamp, &raw mut notification) });
    network.run();
    let event = network.devices[LAMP].event();
    assert_eq!(event.kind, enumerated("CPB_PROTOCOLS_EVENT_DESCRIPTION"));
    assert_eq!(event.protocol, DEVICE_DESCRIPTION);
    assert!(same(event.exchange, notification));
    // SAFETY: the kind names the member.
    assert_eq!(text_of(unsafe { event.detail.description.model }), "Lamp 3");
}

fn receipt(network: &mut Network, transfer: TransferNameFields) -> u32 {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut exchange = NO_EXCHANGE;
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe {
        let transfer = &raw const transfer;
        cpb_protocols_request_receipt(protocols, core, now, &raw const lamp, transfer, &raw mut exchange)
    });
    network.run();
    outcome(network, TRANSFER_RECEIPT, exchange, "RECEIPT").receipt
}

fn a_receipt_tells_how_far_a_transfer_came(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut transfer = TransferNameFields { boot_count: 0, group_state_number: 0, transfer_number: 0 };
    let payload = b"file";
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        let refused = cpb_protocols_open_transfer(protocols, core, now, &raw const lamp, 2, LOCK, &raw mut transfer);
        check(refused, ProtocolsStatus::UnknownProtocol);
        ok(cpb_protocols_open_transfer(protocols, core, now, &raw const lamp, 2, FILES, &raw mut transfer));
    }
    for (packet, name) in [(1, "INCOMPLETE"), (2, "COMPLETE")] {
        // SAFETY: as above.
        let sent = unsafe {
            let (number, reference) = (transfer.transfer_number, &raw const lamp);
            cpb_core_send_data(core, now, reference, number, packet, packet == 2, payload.as_ptr(), payload.len())
        };
        assert_eq!(sent, Status::Ok.value());
        network.run();
        assert_eq!(receipt(network, transfer), enumerated(&format!("CPB_TRANSFER_RECEIPT_{name}")));
    }
    // The application reads such a transfer itself.
    let seen = [EVENT_KIND_TRANSFER_OPENED, EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_PACKET_ACCEPTED];
    assert_eq!(network.devices[LAMP].for_application, seen);
}

fn a_receipt_tells_of_a_notification_and_of_a_discarded_transfer(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut transfer = TransferNameFields { boot_count: 0, group_state_number: 0, transfer_number: 0 };
    let (mut notification, body) = (NO_EXCHANGE, b"opened");
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        let (receiver, sent) = (&raw const lamp, &raw mut notification);
        ok(cpb_protocols_send_notification(protocols, core, now, receiver, LOCK, body.as_ptr(), body.len(), sent));
        ok(cpb_protocols_get_notification_transfer(protocols, &raw const notification, &raw mut transfer));
    }
    network.run();
    assert_eq!(receipt(network, transfer), enumerated("CPB_TRANSFER_RECEIPT_COMPLETE"));

    // SAFETY: as above.
    unsafe {
        ok(cpb_protocols_open_transfer(protocols, core, now, &raw const lamp, 2, FILES, &raw mut transfer));
        let (number, reference) = (transfer.transfer_number, &raw const lamp);
        let sent = cpb_core_send_data(core, now, reference, number, 1, false, body.as_ptr(), body.len());
        assert_eq!(sent, Status::Ok.value());
    }
    network.run();
    let (protocols, core, phone, now) = network.at(LAMP);
    let number = transfer.transfer_number;
    // SAFETY: as above.
    unsafe {
        ok(cpb_protocols_discard_transfer(protocols, core, now, &raw const phone, number));
    }
    network.run();
    // SAFETY: as above.
    unsafe {
        let again = cpb_protocols_discard_transfer(protocols, core, now, &raw const phone, number);
        check(again, ProtocolsStatus::NotHeld);
    }
    assert_eq!(receipt(network, transfer), enumerated("CPB_TRANSFER_RECEIPT_UNKNOWN"));
}

fn only_a_device_without_a_session_is_forgotten(network: &mut Network) {
    let (protocols, core, phone, now) = network.at(LAMP);
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        let refused = cpb_protocols_forget_device(protocols, core, &raw const phone);
        check(refused, ProtocolsStatus::InvalidArgument);
        ok(cpb_protocols_forget_device(protocols, core, &raw const STRANGER));
        ok(cpb_protocols_advance(protocols, core, now));
    }
}

fn a_device_outside_the_group_has_no_session(network: &mut Network) {
    let (protocols, core, _, now) = network.at(PHONE);
    let mut exchange = NO_EXCHANGE;
    // SAFETY: the handles are live and the pointers are to values of the test.
    let refused =
        unsafe { cpb_protocols_send_echo(protocols, core, now, &raw const STRANGER, null(), 0, &raw mut exchange) };
    check(refused, ProtocolsStatus::NoPeerSession);
    assert!(same(exchange, NO_EXCHANGE));
}

fn a_refusal_of_the_core_is_passed_on(network: &mut Network) {
    let (_, core, lamp, now) = network.at(PHONE);
    let stranger = KeyReference::new(&STRANGER.bytes[..usize::from(STRANGER.length)]).unwrap();
    let lamp = KeyReference::new(&lamp.bytes[..usize::from(lamp.length)]).unwrap();
    // SAFETY: the handle is live, and nothing else uses the core until the end of the test.
    let mut device = unsafe {
        let limits = CoreLimits { max_open_transfers: MAX_OPEN_TRANSFERS, receive_window: RECEIVE_WINDOW };
        CoreDevice::new(core, limits, &[])
    }
    .unwrap();
    assert_eq!((device.max_open_transfers(), device.receive_window()), (MAX_OPEN_TRANSFERS, RECEIVE_WINDOW));
    assert!(device.peer(&lamp).is_some() && device.peer(&stranger).is_none());
    let transfer = device.open_transfer(now, &lamp, 2, FILES).unwrap();
    assert_eq!(device.cancel_transfer(now, &lamp, transfer), Ok(()));
    assert_eq!(device.cancel_transfer(now, &lamp, transfer), Err(Status::UnknownTransfer));
    assert_eq!(device.forget_transfers(&stranger, 1), Err(Status::NoPeerSession));
    // The core has places for the limits of so many protocols and refuses one more.
    let refused = (FIRST_UNUSED..=u16::MAX).find_map(|protocol| device.set_receive_limit(protocol, 1).err());
    assert_eq!(refused, Some(Status::Capacity));
    for protocol in (FIRST_UNUSED..).take(RECEIVE_LIMIT_ENTRIES) {
        assert_eq!(device.set_receive_limit(protocol, DEFAULT_RECEIVE_LIMIT), Ok(()));
    }
}

fn protocols_made_during_a_session_wait_for_the_next(network: &mut Network) {
    let core = network.devices[PHONE].core;
    let (_memory, protocols) = new_protocols(core);
    let lamp = network.devices[LAMP].reference;
    let mut exchange = NO_EXCHANGE;
    let now = network.now;
    // SAFETY: the handles are live and the pointers are to values of the test.
    let refused = unsafe {
        ok(cpb_protocols_define_echo(protocols, core, true));
        cpb_protocols_send_echo(protocols, core, now, &raw const lamp, null(), 0, &raw mut exchange)
    };
    check(refused, ProtocolsStatus::SessionBeganBefore);
    network.run();
}

#[test]
fn the_status_of_the_core_is_told() {
    let (_core_memory, core) = new_core(LAMP);
    let (_memory, protocols) = new_protocols(core);
    let mut status = u32::MAX;
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        let told = cpb_protocols_last_core_status(protocols, &raw mut status);
        check(told, ProtocolsStatus::Empty);
        // A null pointer never reaches the core.
        check(cpb_protocols_advance(protocols, null_mut(), 0), ProtocolsStatus::InvalidArgument);
        let told = cpb_protocols_last_core_status(protocols, &raw mut status);
        check(told, ProtocolsStatus::Empty);
        // A core without a session makes an exchange impossible, not the call.
        ok(cpb_protocols_advance(protocols, core, 0));
        assert_eq!(cpb_core_wipe(core), Status::Ok.value());
        check(cpb_protocols_advance(protocols, core, 0), ProtocolsStatus::CoreRefused);
        ok(cpb_protocols_last_core_status(protocols, &raw mut status));
    }
    assert_eq!(status, Status::WrongState.value());
}

#[test]
fn the_payload_of_an_event_is_copied_before_the_core_is_called() {
    let mut payload = *b"payload";
    let mut event: EventFields = empty();
    event.kind = EVENT_KIND_PACKET_ACCEPTED;
    let transfer = TransferFields { peer: STRANGER, direction: 1, transfer_number: 1 };
    let accepted = EventPacketAccepted {
        transfer,
        packet_number: 1,
        end_of_transfer: true,
        payload: LentBytes { bytes: payload.as_ptr(), length: payload.len() },
    };
    event.detail.packet_accepted = accepted;
    let mut copy = EventPayload::new();
    // SAFETY: the event is one of the test and lends bytes of the test.
    let (read, _) = unsafe { read_event(&raw const event, &mut copy) }.unwrap();
    payload.fill(0);
    assert!(matches!(read, Event::PacketAccepted { packet_number: Number::FIRST, end_of_transfer: true, .. }));
    assert_eq!(copy.bytes(), b"payload");
    // No packet carries more.
    let long = [0; MAX_PAYLOAD_LENGTH + 1];
    event.detail.packet_accepted =
        EventPacketAccepted { payload: LentBytes { bytes: long.as_ptr(), length: long.len() }, ..accepted };
    // SAFETY: as above.
    let refused = unsafe { read_event(&raw const event, &mut copy) };
    assert_eq!(refused.err().map(Failure::status), Some(ProtocolsStatus::InvalidArgument));
}
