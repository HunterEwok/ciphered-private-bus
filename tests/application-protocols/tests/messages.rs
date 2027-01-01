// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages that cannot be read, and notifications (application-protocols.md 3.2, 3.8).

use cpb_application_protocols_sys::{
    cpb_notifications_taken, cpb_protocol_form, cpb_protocols_log_cause, cpb_protocols_status,
};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, ECHO, EXCHANGE_HEADER_LENGTH, ExchangeId, MAX_PAYLOAD_LENGTH, Message, Request,
    TRANSFER_RECEIPT, packets,
};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Definition, Detail, ProtocolsEvent, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, NO_DIRECTION_PERMITTED, THIRD, lamp_body, told};
use cpb_application_protocols_tests::stand::{LAMP, LONGEST_NOTIFICATION, OK, SENSOR, Stand, everything, lamp};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_simulator::Participant;

/// The seed of every run in this file.
const SEED: u64 = 0x4E4F_5445;
/// Kinds that Section 10.1 does not assign.
const UNASSIGNED_KINDS: [u8; 4] = [0x00, 0x05, 0x80, 0xFF];

type Cause = cpb_protocols_log_cause;

/// The bodies of the notifications among `events`.
fn news(events: &[ProtocolsEvent]) -> Vec<Vec<u8>> {
    let body = |event: &ProtocolsEvent| match &event.detail {
        Detail::Notification { body } => Some(body.clone()),
        _ => None,
    };
    events.iter().filter_map(body).collect()
}

/// A notification of the asker of another maker with `exchange_number` in its current session.
fn notification(stand: &mut Stand, exchange_number: u32, body: &[u8]) -> Result<Message, Failure> {
    let boot_count = stand.state(ASKER)?.boot_count;
    Ok(Message::Notification { exchange: ExchangeId::new(boot_count, exchange_number), body: body.to_vec() })
}

/// A message whose packet 1 is shorter than the header, or of a kind that is not assigned, is discarded
/// without an answer in every protocol, and the messages after it are taken.
///
/// Requirement: P-006
/// Requirement: P-052
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_unreadable_message_is_discarded_unanswered() -> Result<(), Failure> {
    let test = test_name!("an_unreadable_message_is_discarded_unanswered");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let request = Message::Request(stand.lamp_request(AT_MOST_ONCE, 1, b"on")?).write();
    let mut messages: Vec<Vec<Vec<u8>>> = Vec::new();
    for length in 0..EXCHANGE_HEADER_LENGTH {
        messages.push(vec![request.iter().take(length).copied().collect()]);
    }
    let short: Vec<u8> = request.iter().take(EXCHANGE_HEADER_LENGTH - 1).copied().collect();
    let rest: Vec<u8> = request.iter().skip(EXCHANGE_HEADER_LENGTH - 1).copied().collect();
    messages.push(vec![short, rest]);
    for kind in UNASSIGNED_KINDS {
        messages.push(vec![[&[kind], request.get(1..).unwrap_or_default()].concat()]);
        messages.push(vec![[&[kind], request.get(1..EXCHANGE_HEADER_LENGTH).unwrap_or_default()].concat()]);
    }
    for protocol in [LAMP, ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT] {
        for payloads in &messages {
            stand.logs(ANSWERER)?;
            stand.plain_payloads((ASKER, ANSWERER), protocol, 2, payloads)?;
            stand.settle()?;
            let (events, sent) = (stand.events(ANSWERER)?, stand.plain_messages(ASKER)?);
            let first = payloads.first().cloned().unwrap_or_default();
            stand.check(
                &["P-006", "P-052"],
                "3.2",
                &format!("a message that begins with {first:02x?} is discarded without an answer"),
                &format!("{events:?}; {}", told(&sent)),
                events.is_empty() && sent.is_empty(),
            )?;
            let logs = stand.logs(ANSWERER)?;
            stand.check_recommended(
                &["P-006"],
                "3.2",
                "the discarded message is logged",
                &format!("{logs:?}"),
                logs.iter().any(|log| log.cause == Cause::CPB_PROTOCOLS_LOG_UNREADABLE_MESSAGE),
            )?;
        }
    }
    let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(&["L-014"], "3.6", "a request after them is executed", &told(&answers), executed == 1)?;
    stand.finish()
}

/// Notifications of every length up to the longest are given whole, in whatever order their packets come;
/// longer ones and those with a short packet are discarded.
///
/// Requirement: P-005
/// Requirement: P-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_notification_is_given_whole() -> Result<(), Failure> {
    let test = test_name!("a_notification_is_given_whole");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let first_packet = MAX_PAYLOAD_LENGTH - EXCHANGE_HEADER_LENGTH;
    let longest = first_packet + MAX_PAYLOAD_LENGTH;
    for (number, length) in (1..).zip([0, 1, first_packet, first_packet + 1, longest]) {
        let body: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        let message = notification(&mut stand, number, &body)?;
        stand.plain_payloads((ASKER, ANSWERER), LAMP, LONGEST_NOTIFICATION, &packets(&message.write()))?;
        let mut setup_packet = stand.take_from(ASKER)?;
        let mut data = setup_packet.split_off(1);
        data.reverse();
        let last = data.split_off(data.len().saturating_sub(1));
        stand.deliver_in_order(ANSWERER, &setup_packet)?;
        stand.deliver_in_order(ANSWERER, &data)?;
        let early = stand.events(ANSWERER)?;
        stand.deliver_in_order(ANSWERER, &last)?;
        let given = stand.events(ANSWERER)?;
        let named = given.iter().all(|event| event.exchange == message.exchange() && event.protocol == LAMP);
        stand.check(
            &["P-005"],
            "3.2, 3.8",
            &format!("a notification of {length} bytes is given when its last missing packet comes"),
            &format!("before: {}, after: {:?}", early.len(), news(&given).iter().map(Vec::len).collect::<Vec<_>>()),
            early.is_empty() && named && news(&given) == [body],
        )?;
    }
    let message = notification(&mut stand, 10, &[0; MAX_PAYLOAD_LENGTH])?.write();
    let (short, rest) = message.split_at(MAX_PAYLOAD_LENGTH - 1);
    let too_long = notification(&mut stand, 11, b"news")?.write();
    let cases = [
        (LONGEST_NOTIFICATION, vec![short.to_vec(), rest.to_vec()], "whose first packet is not full"),
        (LONGEST_NOTIFICATION + 1, vec![too_long], "in a transfer longer than the device takes"),
    ];
    for (longest, payloads, what) in cases {
        stand.plain_payloads((ASKER, ANSWERER), LAMP, longest, &payloads)?;
        stand.settle()?;
        let given = stand.events(ANSWERER)?;
        stand.check(
            &[],
            "3.2, 7.3",
            &format!("a notification {what} is not given"),
            &format!("{given:?}"),
            given.is_empty(),
        )?;
    }
    stand.finish()
}

/// Where the protocol asks for it, a notification taken once is discarded each time it comes again; where it
/// does not, every copy is given; where the protocol defines none, none is.
///
/// Requirement: P-028
/// Requirement: P-029
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_notification_is_given_as_often_as_the_protocol_says() -> Result<(), Failure> {
    /// A protocol of the test that defines no notifications.
    const WITHOUT: u16 = 0xF005;
    let test = test_name!("a_notification_is_given_as_often_as_the_protocol_says");
    let mut setup = everything();
    setup.definitions.push(Definition {
        number: WITHOUT,
        private_name: Some("com.example.quiet"),
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        ..lamp()
    });
    let mut stand = Stand::new(test, SEED, vec![None, Some(setup), None])?;
    let message = notification(&mut stand, 5, b"news")?;
    for (protocol, times, row) in [
        (LAMP, 1, "P-028"),
        (SENSOR, 3, "P-028"),
        (WITHOUT, 0, "P-029"),
        (ECHO, 0, "P-029"),
        (TRANSFER_RECEIPT, 0, "P-029"),
    ] {
        stand.logs(ANSWERER)?;
        let mut given = Vec::new();
        for _ in 0..3 {
            stand.plain_message(ASKER, ANSWERER, protocol, &message)?;
            given.extend(news(&stand.events(ANSWERER)?));
        }
        stand.check(
            &[row],
            "3.8",
            &format!("of three copies of a notification in the protocol {protocol:#06x} {times} are given"),
            &format!("{} given", given.len()),
            given.len() == times,
        )?;
        let logs = stand.logs(ANSWERER)?;
        if times == 0 {
            stand.check_recommended(
                &["P-029"],
                "3.8",
                "a notification in a protocol that defines none is logged",
                &format!("{logs:?}"),
                logs.iter().any(|log| log.cause == Cause::CPB_PROTOCOLS_LOG_NOTIFICATION_NOT_TAKEN),
            )?;
        }
    }
    stand.plain_message(THIRD, ANSWERER, LAMP, &message)?;
    let given = news(&stand.events(ANSWERER)?);
    stand.check(
        &["P-028"],
        "3.8",
        "the same identifier from another sender is another notification",
        &format!("{} given", given.len()),
        given.len() == 1,
    )?;
    stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(b"another name")])?;
    stand.new_session(ASKER)?;
    stand.plain_message(ASKER, ANSWERER, LAMP, &message)?;
    let given = news(&stand.events(ANSWERER)?);
    stand.check(
        &["P-028"],
        "3.8",
        "a copy after a new group state and a new session of the sender is discarded too",
        &format!("{} given", given.len()),
        given.is_empty(),
    )?;
    stand.finish()
}

/// Many notifications: what the receiver no longer remembers it does not give again.
///
/// Requirement: P-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_forgotten_notification_is_not_given_again() -> Result<(), Failure> {
    const NOTIFICATIONS: u32 = 12;
    let test = test_name!("a_forgotten_notification_is_not_given_again");
    let mut setup = everything();
    setup.limits.max_request_records = 2;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let mut sent = Vec::new();
    for (round, expected) in [(1, 1), (2, 0)] {
        for number in 1..=NOTIFICATIONS {
            let message = notification(&mut stand, number, &number.to_be_bytes())?;
            stand.plain_message(ASKER, ANSWERER, LAMP, &message)?;
            let given = news(&stand.events(ANSWERER)?).len();
            stand.check(
                &["P-028"],
                "3.8",
                &format!("copy {round} of the notification {number} is given {expected} times"),
                &format!("{given} times"),
                given == expected,
            )?;
            sent.push(message);
        }
    }
    stand.finish()
}

/// A notification needs only the permission from its sender to its receiver; sent again it has the same
/// bytes in a new transfer.
///
/// Requirement: S-020
/// Requirement: S-003
/// Requirement: L-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_notification_needs_one_permission_and_keeps_its_bytes() -> Result<(), Failure> {
    let test = test_name!("a_notification_needs_one_permission_and_keeps_its_bytes");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    stand.permit(ANSWERER, ASKER, false)?;
    let mut seen = Vec::new();
    for length in [0, 1, MAX_PAYLOAD_LENGTH] {
        let body = vec![5; length];
        let (status, id) = stand.notify(ASKER, ANSWERER, LAMP, &body)?;
        stand.sent("cpb_protocols_send_notification", status)?;
        stand.settle()?;
        let expected = Message::Notification { exchange: id, body };
        let first = stand.plain_messages(ANSWERER)?;
        let status = stand.repeat_notification(ASKER, id)?;
        stand.sent("cpb_protocols_repeat_notification", status)?;
        stand.settle()?;
        let again = stand.plain_messages(ANSWERER)?;
        stand.check(
            &["S-020", "L-041"],
            "3.8",
            "with one permission the notification is sent, and sent again with the same bytes",
            &format!("first {}, again {}", told(&first), told(&again)),
            first == [expected.clone()] && again == [expected],
        )?;
        seen.push(id);
    }
    stand.check(
        &["S-004"],
        "3.3",
        "the identifiers grow",
        &format!("{seen:?}"),
        seen.is_sorted_by(|one, next| one < next),
    )?;
    let (status, _) = stand.notify(ASKER, ANSWERER, 0xF0FF, b"")?;
    stand.check(
        &[],
        "3.8",
        "a notification of a protocol that is not defined is refused",
        &format!("{status:?}"),
        status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL,
    )?;
    stand.permit(ASKER, ANSWERER, false)?;
    let mark = stand.world.mark();
    let (status, _) = stand.notify(ASKER, ANSWERER, LAMP, b"news")?;
    let asker = Participant::Device(stand.position(ASKER)?);
    let sent = stand.world.sent_since(asker, mark).len();
    stand.check(
        &["L-041"],
        "3.8",
        "with no direction permitted it is not sent",
        &format!("{status:?}, {sent} messages sent"),
        NO_DIRECTION_PERMITTED.contains(&status) && sent == 0,
    )?;
    stand.finish()
}

/// One counter serves all devices and protocols: requests and notifications of every kind have identifiers
/// that grow (the stand checks each), and a later session goes above them.
///
/// Requirement: S-004
/// Requirement: P-043
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn one_counter_serves_every_exchange() -> Result<(), Failure> {
    let test = test_name!("one_counter_serves_every_exchange");
    let library = || Some(everything());
    let mut stand = Stand::new(test, SEED, vec![library(), library(), library()])?;
    for session in 1..=3 {
        for receiver in [ANSWERER, THIRD] {
            let transfer = stand.open_transfer(ASKER, receiver, 1, cpb_application_protocols_tests::stand::FILES)?.1;
            let made = [
                stand.request(ASKER, receiver, LAMP, 1, &lamp_body(AT_MOST_ONCE, b"on"))?,
                stand.notify(ASKER, receiver, SENSOR, b"news")?,
                stand.echo(ASKER, receiver, b"ping")?,
                stand.ask_description(ASKER, receiver, 1, &[])?,
                stand.send_description(ASKER, receiver)?,
                stand.ask_receipt(ASKER, receiver, transfer)?,
                stand.ask_receipt(ASKER, receiver, transfer)?,
            ];
            stand.settle()?;
            stand.serve(receiver)?;
            let ids: Vec<ExchangeId> = made.iter().map(|(_, id)| *id).collect();
            stand.check(
                &["S-004", "P-043"],
                "3.3, 6.2",
                &format!("in session {session} every new exchange and notification has a greater identifier"),
                &format!("{made:?}"),
                made.iter().all(|(status, _)| *status == OK) && ids.is_sorted_by(|one, next| one < next),
            )?;
            stand.events(ASKER)?;
        }
        if session % 2 == 0 {
            stand.restart(ASKER)?;
        } else {
            stand.new_session(ASKER)?;
        }
    }
    stand.finish()
}

/// Whatever limits a device sets for one sender, a sender that leaves messages unfinished keeps no other
/// from being answered.
///
/// Requirement: P-050
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn unfinished_messages_of_one_sender_leave_room_for_others() -> Result<(), Failure> {
    const UNFINISHED: u32 = 12;
    let test = test_name!("unfinished_messages_of_one_sender_leave_room_for_others");
    let setup: Setup = everything();
    let mut stand = Stand::new(test, SEED, vec![None, Some(setup), None])?;
    for number in 1..=UNFINISHED {
        let request = stand.lamp_request(AT_MOST_ONCE, number, &[0; MAX_PAYLOAD_LENGTH])?;
        let first = packets(&Message::Request(request).write()).first().cloned().unwrap_or_default();
        let transfer = stand.plain_open(ASKER, ANSWERER, LAMP, 2)?;
        stand.plain_packet((ASKER, ANSWERER), transfer, 1, false, &first)?;
        stand.settle()?;
    }
    let request: Request = stand.plain_request(THIRD, ANSWERER, 1, 1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.plain_message(THIRD, ANSWERER, LAMP, &Message::Request(request))?;
    let executed = stand.serve(ANSWERER)?.len();
    let answers = stand.plain_messages(THIRD)?;
    stand.check_recommended(
        &["P-050"],
        "9.4",
        "twelve unfinished requests of one sender leave room to answer another",
        &format!("executed {executed} times, {}", told(&answers)),
        executed == 1 && answers.len() == 1,
    )?;
    stand.finish()
}

/// The application defines a protocol as one whose transfers it reads itself and back while a request comes in: the
/// packet between went to the application, so the request is not whole and is not given to it. The next one is.
///
/// Requirement: P-005
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_whose_packet_went_to_the_application_is_not_whole() -> Result<(), Failure> {
    /// The packets of the request, of which the second goes to the application.
    const PACKETS: u32 = 3;
    const SECOND: u32 = 2;
    let test = test_name!("a_request_whose_packet_went_to_the_application_is_not_whole");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let read_by_the_protocols = Definition { longest_request: PACKETS, ..lamp() };
    let read_by_the_application = Definition {
        form: cpb_protocol_form::CPB_PROTOCOL_FORM_OTHER,
        longest_request: 0,
        longest_response: 0,
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        longest_notification: 0,
        longest_transfer: PACKETS,
        ..lamp()
    };
    let rest = vec![b'x'; MAX_PAYLOAD_LENGTH.saturating_mul(2)];
    let request = Message::Request(stand.lamp_request(AT_MOST_ONCE, 1, &rest)?).write();
    let payloads = packets(&request);
    let protocols = stand.protocols(ANSWERER)?;
    let mut defined = vec![protocols.define_protocol(&read_by_the_protocols)];
    let transfer = stand.plain_open(ASKER, ANSWERER, LAMP, PACKETS)?;
    for (number, payload) in (1..=PACKETS).zip(&payloads) {
        let definition = if number == SECOND { &read_by_the_application } else { &read_by_the_protocols };
        defined.push(protocols.define_protocol(definition));
        stand.plain_packet((ASKER, ANSWERER), transfer, number, number == PACKETS, payload)?;
        stand.settle()?;
    }
    let is_defined = defined.iter().all(|status| *status == OK);
    stand.check(&[], "1", "a protocol is defined anew", &format!("{defined:?}"), is_defined)?;
    let logs = stand.logs(ANSWERER)?;
    let given = stand.requests(ANSWERER)?;
    stand.check(
        &["P-005"],
        "3.2",
        "a request of which the application took a packet itself is discarded",
        &format!("{} packets sent, {} requests given; {logs:?}", payloads.len(), given.len()),
        given.is_empty() && logs.iter().any(|log| log.cause == Cause::CPB_PROTOCOLS_LOG_PROTOCOL_NOT_TAKEN),
    )?;
    let whole = Message::Request(stand.lamp_request(AT_MOST_ONCE, 2, b"on")?);
    stand.plain_message(ASKER, ANSWERER, LAMP, &whole)?;
    let given = stand.requests(ANSWERER)?;
    stand.check(&[], "3.2", "the next request is given", &format!("{}", given.len()), given.len() == 1)?;
    stand.finish()
}
