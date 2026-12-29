// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Transfer Receipt (`application-protocols.md` 6 and Appendix A.3).

use cpb::device::events::{Event, PayloadPlace};
use cpb::device::log::KeyReference;
use cpb::device::names::Role;
use cpb::device::transfers::EndReason;
use cpb::status::Status;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

/// The group state number of Appendix A.3 and of the scripted device.
const GROUP_STATE: u32 = 12;

fn bench() -> Bench {
    Bench::new(limits())
}

fn name(transfer_number: u32) -> TransferName {
    TransferName { boot_count: PEER_BOOT, group_state_number: GROUP_STATE, transfer_number }
}

/// What the scripted device answers to a question of `requester`.
fn receipt(bench: &mut Bench, requester: u8, name: TransferName) -> TransferReceipt {
    // Above the numbers of the transfers that are asked about.
    let number = u32::MAX.checked_sub(u32::try_from(bench.device.state.state_version).unwrap()).unwrap();
    bench.sent();
    let body =
        [name.boot_count.to_be_bytes(), name.group_state_number.to_be_bytes(), name.transfer_number.to_be_bytes()];
    bench.message(requester, number, TRANSFER_RECEIPT, &request(number, BOOT, 1, &body.concat()));
    let calls = core::mem::take(&mut bench.device.calls);
    let answers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(call, Call::Open { receiver, protocol: TRANSFER_RECEIPT, .. } if *receiver == device(requester))
        })
        .collect();
    assert_eq!(answers.len(), 1, "{calls:?}");
    let mut payloads = calls.iter().filter_map(|call| match call {
        Call::Data { payload, .. } => Some(payload),
        _ => None,
    });
    let (Some(message), None) = (payloads.next(), payloads.next()) else { panic!("{calls:?}") };
    let Some(message::FirstPacket::Response { exchange, body }) = message::read_first_packet(message) else {
        panic!("{message:?}");
    };
    assert_eq!(exchange, exchange_of_peer(number));
    TransferReceipt::read(body).unwrap()
}

fn open(bench: &mut Bench, sender: u8, number: u32) {
    assert_eq!(bench.open(sender, number, 3, FILES), Handled::ForApplication);
}

fn packet(bench: &mut Bench, sender: u8, number: u32, packet: u32, last: bool) {
    assert_eq!(bench.packet(sender, number, packet, last, b"file"), Handled::ForApplication);
}

fn request_receipt(network: &mut Network, name: TransferName) -> ExchangeId {
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    protocols.request_receipt(core, now, &lamp, name).unwrap()
}

#[test]
fn the_messages_of_appendix_a() {
    let mut bench = bench();
    open(&mut bench, FIRST, 5);
    packet(&mut bench, FIRST, 5, 1, true);
    let question = hex("01 00000007 0000002b 00000003 00000001 00000007 0000000c 00000005");
    bench.message(FIRST, 6, TRANSFER_RECEIPT, &question);
    assert_eq!(bench.sent(), [hex("02 00000007 0000002b 01")]);
}

#[test]
fn the_sender_of_a_transfer_learns_how_far_it_came() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let refused = protocols.open_transfer(core, now, &lamp, 2, LOCK);
    assert_eq!(refused, Err(Refusal::UnknownProtocol));
    let transfer = protocols.open_transfer(core, now, &lamp, 2, FILES).unwrap();
    let steps = [(1, TransferReceipt::Incomplete), (2, TransferReceipt::Complete)];
    // The answer changes with time, and each question is an exchange of its own.
    for (number, receipt) in steps {
        let (core, _, now) = network.at(PHONE);
        core.send_data(now, lamp.as_bytes(), transfer.transfer_number, number, number == 2, b"file").unwrap();
        network.run();
        let exchange = request_receipt(&mut network, transfer);
        network.run();
        assert_eq!(network.devices[PHONE].seen(), [Seen::Receipt { exchange, receipt }]);
    }
    // A new session of the receiver knows nothing of it.
    network.restart_session(LAMP);
    let exchange = request_receipt(&mut network, transfer);
    network.run();
    let receipt = TransferReceipt::Unknown;
    assert_eq!(network.devices[PHONE].seen(), [Seen::Receipt { exchange, receipt }]);
}

#[test]
fn the_sender_of_a_notification_can_ask_about_it() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let notification = protocols.send_notification(core, now, &lamp, LOCK, b"opened").unwrap();
    let lost = protocols.notification_transfer(notification).unwrap();
    network.run_losing(PHONE);
    let (core, protocols, now) = network.at(PHONE);
    protocols.repeat_notification(core, now, notification).unwrap();
    let copy = protocols.notification_transfer(notification).unwrap();
    network.run();
    for (transfer, receipt) in [(lost, TransferReceipt::Unknown), (copy, TransferReceipt::Complete)] {
        let exchange = request_receipt(&mut network, transfer);
        network.run();
        assert_eq!(network.devices[PHONE].seen(), [Seen::Receipt { exchange, receipt }]);
    }
}

#[test]
fn each_notification_has_the_transfer_it_was_sent_in() {
    let mut bench = bench();
    let receiver = device(FIRST);
    for number in [1, 2] {
        let sent = bench.protocols.send_notification(&mut bench.device, NOW, &receiver, LOCK, b"opened").unwrap();
        assert_eq!(bench.protocols.notification_transfer(sent).unwrap().transfer_number, number);
    }
    assert_eq!(bench.protocols.notification_transfer(exchange_of_peer(1)), None);
}

#[test]
fn a_notification_has_a_transfer_once_a_packet_of_it_was_taken() {
    let mut bench = bench();
    bench.device.data_results.push_back(Status::Blocked);
    let sent = bench.protocols.send_notification(&mut bench.device, NOW, &device(FIRST), LOCK, b"opened").unwrap();
    assert_eq!(bench.protocols.notification_transfer(sent), None);
    bench.protocols.advance(&mut bench.device, NOW);
    let first = bench.protocols.notification_transfer(sent).unwrap();
    assert_eq!(first.transfer_number, 1);
    // A copy of which nothing was sent yet leaves the transfer that has carried the notification.
    bench.device.data_results.extend([Status::Blocked, Status::NotPermitted]);
    bench.protocols.repeat_notification(&mut bench.device, NOW, sent).unwrap();
    assert_eq!(bench.protocols.notification_transfer(sent), Some(first));
    bench.protocols.advance(&mut bench.device, NOW);
    assert_eq!(bench.protocols.notification_transfer(sent), Some(first));
}

#[test]
fn a_transfer_is_known_by_its_sender_and_its_whole_name() {
    let mut bench = bench();
    open(&mut bench, FIRST, 5);
    packet(&mut bench, FIRST, 5, 2, true);
    assert_eq!(receipt(&mut bench, FIRST, name(5)), TransferReceipt::Incomplete);
    packet(&mut bench, FIRST, 5, 1, false);
    assert_eq!(receipt(&mut bench, FIRST, name(5)), TransferReceipt::Complete);
    // It is remembered, and other names are not known.
    assert_eq!(receipt(&mut bench, FIRST, name(5)), TransferReceipt::Complete);
    assert_eq!(receipt(&mut bench, SECOND, name(5)), TransferReceipt::Unknown);
    let others = [
        name(4),
        TransferName { boot_count: PEER_BOOT + 1, ..name(5) },
        TransferName { group_state_number: GROUP_STATE + 1, ..name(5) },
    ];
    for other in others {
        assert_eq!(receipt(&mut bench, FIRST, other), TransferReceipt::Unknown);
    }
}

#[test]
fn a_transfer_that_was_cut_short_or_is_not_wanted_is_unknown() {
    let mut bench = bench();
    for number in [5, 6, 7] {
        open(&mut bench, FIRST, number);
        packet(&mut bench, FIRST, number, 1, false);
    }
    assert_eq!(bench.ended(incoming(FIRST, 5), EndReason::Forgotten), Handled::ForApplication);
    assert_eq!(receipt(&mut bench, FIRST, name(5)), TransferReceipt::Unknown);

    let first = device(FIRST);
    bench.forgets();
    let discarded = bench.protocols.discard_transfer(&mut bench.device, NOW, &first, 7);
    assert_eq!(discarded, Ok(()));
    // It is forgotten once the earlier one is whole.
    assert_eq!(bench.forgets(), []);
    assert_eq!(receipt(&mut bench, FIRST, name(7)), TransferReceipt::Unknown);
    assert_eq!(receipt(&mut bench, FIRST, name(6)), TransferReceipt::Incomplete);
    assert_eq!(bench.forgets(), []);
    packet(&mut bench, FIRST, 6, 2, true);
    assert_eq!(bench.forgets(), [Call::Forget { sender: first, threshold: 7 }]);
    for (sender, number) in [(first, 6), (first, 9), (device(SECOND), 7)] {
        let refused = bench.protocols.discard_transfer(&mut bench.device, NOW, &sender, number);
        assert_eq!(refused, Err(Refusal::NotHeld));
    }
    assert_eq!(bench.open(FIRST, 8, 2, LOCK), Handled::Taken);
    let refused = bench.protocols.discard_transfer(&mut bench.device, NOW, &first, 8);
    assert_eq!(refused, Err(Refusal::NotHeld));
}

/// However many packets it has: every packet was taken, but the message was not.
#[test]
fn a_discarded_message_is_unknown() {
    let mut bench = bench();
    let mut asked = |sent: &mut dyn FnMut(&mut Bench), number, receipt_of: TransferReceipt| {
        sent(&mut bench);
        assert_eq!(receipt(&mut bench, FIRST, name(number)), receipt_of, "transfer {number}");
        bench.seen();
    };
    let mut give = |number, protocol, message: Vec<u8>, receipt_of| {
        asked(&mut |bench| bench.message(FIRST, number, protocol, &message), number, receipt_of);
    };
    let (complete, unknown) = (TransferReceipt::Complete, TransferReceipt::Unknown);
    give(1, LOCK, notification(1, b"on"), complete);
    give(2, LOCK, notification(1, b"on"), unknown);
    give(3, DEVICE_DESCRIPTION, notification(3, b"?"), unknown);
    give(4, MIXED, request(4, BOOT, 1, &[READ]), complete);
    // Refused with an error, not understood, without a length for its response.
    give(5, MIXED, request(5, BOOT, 1, b"?"), unknown);
    give(6, DEVICE_DESCRIPTION, request(6, BOOT, 1, b""), unknown);
    give(7, TRANSFER_RECEIPT, request(7, BOOT, 1, b""), unknown);
    give(8, LOCK, request(8, BOOT, 0, b""), unknown);
    give(9, ECHO, request(9, BOOT, 1, b"data"), complete);
    // An answer to no exchange, and a message of an unknown kind.
    give(10, LOCK, written(|buffer| message::write_response(buffer, exchange_of_peer(10), b"")), unknown);
    give(11, LOCK, vec![0; EXCHANGE_HEADER_LENGTH], unknown);
}

#[test]
fn an_answer_is_known_unless_it_is_not_understood() {
    for (body, told) in [(b"data", TransferReceipt::Complete), (b"date", TransferReceipt::Unknown)] {
        let mut bench = bench();
        let exchange = bench.protocols.send_echo(&mut bench.device, NOW, &device(FIRST), b"data").unwrap();
        bench.message(FIRST, 1, ECHO, &written(|buffer| message::write_response(buffer, exchange, body)));
        assert_eq!(receipt(&mut bench, FIRST, name(1)), told);
    }
}

#[test]
fn a_transfer_that_the_receive_limit_cuts_is_not_waited_for() {
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 5, 9, FILES), Handled::ForApplication);
    for number in 1..=8 {
        packet(&mut bench, FIRST, 5, number, false);
    }
    assert_eq!(receipt(&mut bench, FIRST, name(5)), TransferReceipt::Unknown);
}

/// The events of a change of state, each with what the state is afterwards.
#[test]
fn a_transfer_opened_before_a_change_of_state_has_no_name_after_it() {
    type Change = fn(&mut Bench);
    let restarted: Change = |bench| bench.peer(FIRST).boot_count += 1;
    let regrouped: Change = |bench| bench.device.state.group_state_number += 1;
    let of_first = Event::PeerSessionStarted { device: device(FIRST) };
    let of_second = Event::PeerSessionStarted { device: device(SECOND) };
    let of_group = Event::GroupStateAccepted {
        epoch: 1,
        group_state_number: number_of(GROUP_STATE + 1),
        role: Role::Member,
        own_name: PayloadPlace::default(),
        group_name: PayloadPlace::default(),
        application_data_hash: PayloadPlace::default(),
    };
    let nothing: Change = |_| {};
    let cases = [
        (restarted, of_first, 1, 0, TransferReceipt::Unknown),
        (regrouped, of_group, 0, 1, TransferReceipt::Unknown),
        // A change that is reported about another device, or before the transfer opened.
        (nothing, of_second, 0, 0, TransferReceipt::Complete),
    ];
    for (change, event, boot_count, group_state, told) in cases {
        let mut bench = bench();
        // The logical device is in the later state already, whose event comes after this one.
        change(&mut bench);
        let opened = bench.device.state.state_version + 1;
        bench.device.state.state_version += 2;
        let opening = Event::TransferOpened {
            transfer: incoming(FIRST, 5),
            max_transfer_length: 3,
            receive_limit: 8,
            application_protocol: FILES,
        };
        let _ = bench.protocols.handle_event(&mut bench.device, NOW, &opening, opened);
        let _ = bench.protocols.handle_event(&mut bench.device, NOW, &event, opened + 1);
        packet(&mut bench, FIRST, 5, 1, true);
        let named = TransferName {
            boot_count: PEER_BOOT + boot_count,
            group_state_number: GROUP_STATE + group_state,
            transfer_number: 5,
        };
        assert_eq!(receipt(&mut bench, FIRST, named), told, "{event:?}");
        // The next one has the name of its own state.
        let _ = bench.event(event);
        open(&mut bench, FIRST, 6);
        packet(&mut bench, FIRST, 6, 1, true);
        let next = TransferName { transfer_number: 6, ..named };
        assert_eq!(receipt(&mut bench, FIRST, next), TransferReceipt::Complete, "{event:?}");
    }
}

#[test]
fn as_many_ended_transfers_are_remembered_as_the_memory_has_places() {
    let mut bench = bench();
    open(&mut bench, SECOND, 1);
    for number in 1..100 {
        open(&mut bench, FIRST, number);
        packet(&mut bench, FIRST, number, 1, true);
    }
    assert_eq!(receipt(&mut bench, FIRST, name(1)), TransferReceipt::Unknown);
    assert_eq!(receipt(&mut bench, FIRST, name(99)), TransferReceipt::Complete);
    assert_eq!(receipt(&mut bench, SECOND, name(1)), TransferReceipt::Incomplete);
}

#[test]
fn a_question_without_the_whole_name_is_malformed() {
    for length in [0, 11] {
        let mut bench = bench();
        bench.message(FIRST, 1, TRANSFER_RECEIPT, &request(1, BOOT, 1, &vec![0; length]));
        assert_eq!(bench.sent(), [error(1, ErrorCode::MALFORMED_REQUEST, Some(LogCause::MalformedBody))]);
    }
}

/// A later version of the protocol adds fields at the end (`application-protocols.md` 2.3).
#[test]
fn the_bytes_after_a_question_are_skipped() {
    let mut bench = bench();
    open(&mut bench, FIRST, 5);
    let question = hex("01 00000007 0000002b 00000003 00000001 00000007 0000000c 00000005 0a0b");
    bench.message(FIRST, 6, TRANSFER_RECEIPT, &question);
    assert_eq!(bench.sent(), [hex("02 00000007 0000002b 02")]);
}

#[test]
fn every_first_byte_of_an_answer_is_a_receipt() {
    let answers = [
        (&[1][..], Some(TransferReceipt::Complete)),
        (&[2], Some(TransferReceipt::Incomplete)),
        (&[3], Some(TransferReceipt::Unknown)),
        (&[0], Some(TransferReceipt::Unknown)),
        (&[255], Some(TransferReceipt::Unknown)),
        (&[], None),
        (&[1, 2], Some(TransferReceipt::Complete)),
    ];
    for (body, receipt) in answers {
        let mut bench = bench();
        let first: KeyReference = device(FIRST);
        let exchange = bench.protocols.request_receipt(&mut bench.device, NOW, &first, name(5)).unwrap();
        let message = written(|buffer| message::write_response(buffer, exchange, body));
        bench.message(FIRST, 1, TRANSFER_RECEIPT, &message);
        let outcome = receipt.map_or(Seen::NotUnderstood { exchange }, |receipt| Seen::Receipt { exchange, receipt });
        assert_eq!(bench.seen(), [outcome]);
    }
}

#[test]
fn the_refusals_of_the_logical_device_are_told() {
    let mut bench = bench();
    bench.device.open_results.push_back(Status::NotPermitted);
    let refused = bench.protocols.open_transfer(&mut bench.device, NOW, &device(FIRST), 1, FILES);
    assert_eq!(refused, Err(Refusal::NotPermitted));
}

/// Their numbers name protocols of the form, whether this device takes part in them or not.
#[test]
fn a_transfer_of_a_standard_protocol_is_never_opened() {
    let mut bench = bench();
    bench.protocols.tables.protocols.fill(None);
    for protocol in [ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT] {
        let refused = bench.protocols.open_transfer(&mut bench.device, NOW, &device(FIRST), 1, protocol);
        assert_eq!(refused, Err(Refusal::UnknownProtocol));
    }
    assert!(bench.protocols.open_transfer(&mut bench.device, NOW, &device(FIRST), 1, FILES).is_ok());
}
