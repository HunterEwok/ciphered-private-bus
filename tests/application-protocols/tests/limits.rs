// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Receive limits and open transfers (application-protocols.md 7.3).

use cpb_application_protocols_sys::{cpb_notifications_taken, cpb_protocols_status, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, ECHO, MAX_PAYLOAD_LENGTH, Message, TRANSFER_RECEIPT, packets,
};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Definition, Detail, IDEMPOTENT, Offered, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, lamp_body, told, told_outcome};
use cpb_application_protocols_tests::stand::{
    FILES, LAMP, LONGEST_FILE, LONGEST_RESPONSE, OK, SENSOR, Stand, everything, lamp, limits,
};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_simulator::Participant;
use cpb_simulator::interface::EventDetail;
use cpb_sys::cpb_event_kind;

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4D54;

/// The receive limit the core of the answerer applies to a transfer of `protocol`.
fn receive_limit(stand: &mut Stand, protocol: u16) -> Result<Option<u64>, Failure> {
    /// Where the limit of the receiver stands among the numbers of an opened transfer.
    const RECEIVE_LIMIT: usize = 1;
    let mark = stand.world.mark();
    stand.plain_payloads((ASKER, ANSWERER), protocol, 1, &[Vec::new()])?;
    stand.settle()?;
    let receiver = Participant::Device(stand.position(ANSWERER)?);
    let events = stand.world.events_since(receiver, mark);
    let opened = events.iter().find(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
    Ok(opened.and_then(|event| match &event.detail {
        EventDetail::Transfer { numbers, .. } => numbers.get(RECEIVE_LIMIT).copied(),
        _ => None,
    }))
}

/// The receive limit of a protocol is the greater of the longest request the device takes and the largest
/// response it asks for; that of another form is the longest transfer.
///
/// Requirement: P-045
/// Requirement: S-024
/// Requirement: S-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_receive_limit_is_the_greater_of_two() -> Result<(), Failure> {
    const ONLY_ASKS: u16 = 0xF013;
    const TAKES_MORE: u16 = 0xF012;
    /// Three protocols of this test.
    const ASKS_MORE: u16 = 0xF011;
    let test = test_name!("the_receive_limit_is_the_greater_of_two");
    let defined = |number, private_name, longest_request, longest_response| Definition {
        number,
        private_name: Some(private_name),
        longest_request,
        longest_response,
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        longest_notification: 0,
        ..lamp()
    };
    let mut setup = everything();
    setup.definitions.extend([
        defined(ASKS_MORE, "com.example.asks", 1, 3),
        defined(TAKES_MORE, "com.example.takes", 3, 1),
        defined(ONLY_ASKS, "com.example.only", 0, 2),
    ]);
    setup.limits.max_protocols = 9;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let expected = [
        (ASKS_MORE, 3),
        (TAKES_MORE, 3),
        (ONLY_ASKS, 2),
        (ECHO, 1),
        (TRANSFER_RECEIPT, 1),
        (DEVICE_DESCRIPTION, LONGEST_RESPONSE),
        (FILES, LONGEST_FILE),
    ];
    for (protocol, longest) in expected {
        let limit = receive_limit(&mut stand, protocol)?;
        stand.check(
            &["P-045"],
            "7.3",
            &format!("the core takes {longest} data packets in a transfer of {protocol:#06x}"),
            &format!("{limit:?}"),
            limit == Some(u64::from(longest)),
        )?;
    }
    stand.finish()
}

/// Later messages that are taken whole do not make the core forget the transfer of an earlier message that
/// is still coming.
///
/// Requirement: P-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_earlier_message_is_not_forgotten_for_later_ones() -> Result<(), Failure> {
    let test = test_name!("an_earlier_message_is_not_forgotten_for_later_ones");
    for mode in [IDEMPOTENT, AT_MOST_ONCE] {
        let mut stand = Stand::plain_asker(test, SEED, everything())?;
        let slow = stand.lamp_request(mode, 1, &[3; MAX_PAYLOAD_LENGTH])?;
        let payloads = packets(&Message::Request(slow.clone()).write());
        let transfer = stand.plain_open(ASKER, ANSWERER, LAMP, 2)?;
        let [first, last] = payloads.as_slice() else {
            return Err(Failure::from("a request of two data packets is not two long"));
        };
        stand.plain_packet((ASKER, ANSWERER), transfer, 1, false, first)?;
        stand.settle()?;
        for number in 2..=4 {
            let echo = stand.plain_request(ASKER, ANSWERER, number, 1, b"ping")?;
            let answers = stand.asks(ECHO, &echo)?;
            stand.check(&["P-034"], "4", "an echo after it is answered", &told(&answers), answers.len() == 1)?;
        }
        stand.plain_packet((ASKER, ANSWERER), transfer, 2, true, last)?;
        stand.settle()?;
        let executed = stand.serve(ANSWERER)?.len();
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &["P-047"],
            "7.3",
            "the earlier request is taken whole and executed",
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 1 && answers.len() == 1,
        )?;
        stand.finish()?;
    }
    Ok(())
}

/// The receipt of a transfer that was whole stays complete, or becomes unknown when the device has forgotten
/// it, and is never incomplete.
///
/// Requirement: L-026
/// Requirement: L-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_whole_transfer_is_complete_or_forgotten() -> Result<(), Failure> {
    let test = test_name!("a_whole_transfer_is_complete_or_forgotten");
    let mut stand = Stand::both(test, SEED)?;
    let mut names = Vec::new();
    for _ in 0..=limits().max_remembered_transfers.saturating_mul(2) {
        let (status, name) = stand.open_transfer(ASKER, ANSWERER, 1, FILES)?;
        stand.sent("cpb_protocols_open_transfer", status)?;
        stand.plain_packet((ASKER, ANSWERER), name.transfer_number, 1, true, b"file")?;
        stand.settle()?;
        names.push(name);
    }
    let latest = names.last().copied();
    for name in names {
        let (status, question) = stand.ask_receipt(ASKER, ANSWERER, name)?;
        stand.sent("cpb_protocols_request_receipt", status)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, question)?;
        let receipt = ended.as_ref().map(|ended| ended.receipt);
        let complete = receipt == Some(cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_COMPLETE);
        let unknown = receipt == Some(cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_UNKNOWN);
        stand.check(
            &["L-026", "L-028"],
            "6.1",
            "the receipt is complete, or unknown for one before the latest",
            &format!("{name:?}, the latest {latest:?}: {}", told_outcome(ended.as_ref())),
            complete || (unknown && Some(name) != latest),
        )?;
    }
    stand.finish()
}

/// What was said about a device that has left the group is forgotten; about one that has a session it is not.
///
/// Requirement: P-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn only_a_device_that_left_is_forgotten() -> Result<(), Failure> {
    let test = test_name!("only_a_device_that_left_is_forgotten");
    let mut stand = Stand::both(test, SEED)?;
    let status = stand.set_taken_from(ANSWERER, LAMP, ASKER, false)?;
    stand.sent("cpb_protocols_set_taken_from", status)?;
    let asker = stand.reference(ASKER)?;
    let status = stand.forget_device(ANSWERER, &asker)?;
    stand.check(
        &[],
        "3.8",
        "a device in a session is not forgotten",
        &format!("{status:?}"),
        status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
    )?;
    let exchange = stand.sends_lamp(1, &lamp_body(IDEMPOTENT, b"on"))?;
    stand.settle()?;
    let events = stand.events(ANSWERER)?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(
        &["S-018"],
        "3.6",
        "the protocol is still not taken from it",
        &format!("{events:?}, {}", told_outcome(ended.as_ref())),
        events.is_empty() && ended.is_none(),
    )?;
    let status = stand.forget_device(ANSWERER, &vec![0x5A; asker.len()])?;
    stand.check(&[], "3.8", "a device without a session is", &format!("{status:?}"), status == OK)?;
    stand.finish()
}

/// Whether an event is a notification.
const fn is_news(detail: &Detail) -> bool {
    matches!(detail, Detail::Notification { .. })
}

/// A long run of notifications one after another fills no place for good: every one is given.
///
/// Requirement: P-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_long_run_of_notifications_is_given_whole() -> Result<(), Failure> {
    const NOTIFICATIONS: u32 = 60;
    let test = test_name!("a_long_run_of_notifications_is_given_whole");
    let mut stand = Stand::both(test, SEED)?;
    for number in 0..NOTIFICATIONS {
        let (status, id) = stand.notify(ASKER, ANSWERER, LAMP, &number.to_be_bytes())?;
        stand.sent("cpb_protocols_send_notification", status)?;
        stand.settle()?;
        let events = stand.events(ANSWERER)?;
        stand.check(
            &["P-047"],
            "3.8, 7.3",
            &format!("the notification {number} is given"),
            &format!("{events:?}"),
            matches!(events.as_slice(), [event] if event.exchange == id && is_news(&event.detail)),
        )?;
    }
    stand.finish()
}

/// The statuses of calls that each take a place: as many as there are places pass, and the next is refused.
fn takes_every_place(stand: &Stand, what: &str, places: u32, statuses: &[cpb_protocols_status]) -> Result<(), Failure> {
    let (last, others) = statuses.split_last().ok_or("no call")?;
    stand.check(
        &[],
        "3.6, 9.4",
        &format!("{what}: with {places} places, the call after as many is the first that is refused"),
        &format!("{statuses:?}"),
        others.iter().all(|status| *status == OK) && *last == cpb_protocols_status::CPB_PROTOCOLS_STATUS_NO_ROOM,
    )
}

/// The library of `setup` sends requests, leaves out protocols of a device and defines protocols until it has no room.
fn fills_the_places_of_an_asker(test: &str, setup: &Setup) -> Result<(), Failure> {
    /// The protocols that the device does not take from the other one, more than there are places in any setup.
    const NOT_TAKEN: [u16; 6] = [LAMP, SENSOR, FILES, ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT];
    /// The protocols that the test defines beside those of the setup, more than there are places.
    const DEFINED: [u16; 6] = [0xF021, 0xF022, 0xF023, 0xF024, 0xF025, 0xF026];
    let mut stand = Stand::plain_answerer(test, SEED, setup.clone())?;
    let few = setup.limits.max_exchanges;
    let calls = usize::try_from(few).unwrap_or(usize::MAX).saturating_add(1);
    let mut sent = Vec::new();
    for _ in 0..calls {
        sent.push(stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(IDEMPOTENT, b"on"))?.0);
        stand.settle()?;
    }
    takes_every_place(&stand, "exchanges", few, &sent)?;
    let mut left_out = Vec::new();
    for protocol in NOT_TAKEN.into_iter().take(calls) {
        left_out.push(stand.set_taken_from(ASKER, protocol, ANSWERER, false)?);
    }
    takes_every_place(&stand, "exceptions", few, &left_out)?;
    let protocols = stand.protocols(ASKER)?;
    let defined: Vec<cpb_protocols_status> = DEFINED
        .into_iter()
        .take(calls)
        .map(|number| {
            protocols.define_protocol(&Definition { number, private_name: Some("com.example.more"), ..lamp() })
        })
        .collect();
    takes_every_place(&stand, "definitions beside those of the setup", few, &defined)?;
    stand.finish()
}

/// The library of `setup` is asked until its application has as many requests as there are places.
fn fills_the_places_of_an_answerer(test: &str, setup: &Setup) -> Result<(), Failure> {
    let mut stand = Stand::plain_asker(test, SEED, setup.clone())?;
    let few = setup.limits.max_incoming_messages;
    let mut given = 0;
    for number in 1..=few.saturating_mul(2).saturating_add(1) {
        let request = stand.lamp_request(IDEMPOTENT, number, b"on")?;
        stand.asks(LAMP, &request)?;
        given += stand.requests(ANSWERER)?.len();
    }
    stand.check(
        &["L-012"],
        "3.6",
        &format!("the application executes at least one request and at most {few}, as many as there are places"),
        &format!("{given} at once"),
        given > 0 && given <= usize::try_from(few).unwrap_or(usize::MAX),
    )?;
    stand.finish()
}

/// A device holds as much as its limits say, also when their number is odd and when its memory has room for more.
///
/// Requirement: L-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn larger_memory_makes_no_more_places() -> Result<(), Failure> {
    const PLACES: [u32; 3] = [1, 3, 5];
    /// The protocols of `everything`: those of the document and the private ones.
    const DEFINED: u32 = 6;
    let test = test_name!("larger_memory_makes_no_more_places");
    for memory in [Offered::Fit, Offered::TwiceAsLarge] {
        for few in PLACES {
            let mut setup = everything();
            setup.memory = memory;
            setup.limits.max_exchanges = few;
            setup.limits.max_exceptions = few;
            setup.limits.max_protocols = few.saturating_add(DEFINED);
            setup.limits.max_incoming_messages = few;
            setup.limits.max_messages_per_sender = few;
            fills_the_places_of_an_asker(test, &setup)?;
            fills_the_places_of_an_answerer(test, &setup)?;
        }
    }
    Ok(())
}
