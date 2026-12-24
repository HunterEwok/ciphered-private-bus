// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Echo (application-protocols.md 4) and Transfer Receipt (6), which the library asks and answers itself.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_protocols_status, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{
    ECHO, ExchangeId, MAX_ECHO_DATA_LENGTH, Message, TRANSFER_RECEIPT, TransferName, code,
};
use cpb_application_protocols_tests::protocols::Ended;
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, THIRD, ended_with, told, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, OK, Stand, everything};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x4543_484F;
/// The time a message takes in the test of the round trip time, in milliseconds.
const ONE_WAY_TIME: u64 = 70;
/// The transfers a member sends before the one whose receipt another member asks for: more than that other
/// member sends itself, whose own transfers then have other names.
const EARLIER_TRANSFERS: usize = 8;

type Outcome = cpb_exchange_outcome;
type Receipt = cpb_transfer_receipt;

const COMPLETE: Receipt = Receipt::CPB_TRANSFER_RECEIPT_COMPLETE;
const INCOMPLETE: Receipt = Receipt::CPB_TRANSFER_RECEIPT_INCOMPLETE;
const UNKNOWN: Receipt = Receipt::CPB_TRANSFER_RECEIPT_UNKNOWN;

/// Data of every length come back unchanged, in one data packet.
///
/// Requirement: P-034
/// Requirement: S-024
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_echo_returns_the_data_unchanged() -> Result<(), Failure> {
    let test = test_name!("an_echo_returns_the_data_unchanged");
    let mut stand = Stand::both(test, SEED)?;
    for length in [0, 1, 256, MAX_ECHO_DATA_LENGTH] {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        let (status, exchange) = stand.echo(ASKER, ANSWERER, &data)?;
        stand.sent("cpb_protocols_send_echo", status)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["P-034", "S-024"],
            "4",
            &format!("{length} bytes come back"),
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_ECHO),
        )?;
    }
    let (status, _) = stand.echo(ASKER, ANSWERER, &[0; MAX_ECHO_DATA_LENGTH + 1])?;
    stand.check(
        &["S-024"],
        "4",
        "more data than max_echo_data_length are refused",
        &format!("{status:?}"),
        status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_TOO_LONG,
    )?;
    stand.finish()
}

/// The responder returns the data to a device of another maker byte for byte, and takes no request of two
/// data packets.
///
/// Requirement: P-034
/// Requirement: S-024
/// Requirement: L-011
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_echo_is_answered_in_one_packet() -> Result<(), Failure> {
    let test = test_name!("an_echo_is_answered_in_one_packet");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    for (number, length) in (1..).zip([0, 1, MAX_ECHO_DATA_LENGTH]) {
        let data: Vec<u8> = (0..=u8::MAX).rev().cycle().take(length).collect();
        let request = stand.plain_request(ASKER, ANSWERER, number, 1, &data)?;
        let answers = stand.asks(ECHO, &request)?;
        stand.check(
            &["P-034"],
            "4",
            &format!("{length} bytes are returned unchanged"),
            &told(&answers),
            answers == [Message::response(request.exchange, &data)],
        )?;
    }
    let request = stand.plain_request(ASKER, ANSWERER, 9, 2, &[1; MAX_ECHO_DATA_LENGTH + 1])?;
    let answers = stand.asks(ECHO, &request)?;
    stand.check(
        &["S-024", "L-011"],
        "4, 3.6",
        "a request of two data packets gets request_too_long",
        &told(&answers),
        answers == [Message::error(request.exchange, code::REQUEST_TOO_LONG)],
    )?;
    stand.finish()
}

/// Data that differ from those sent have the outcome response not understood.
///
/// Requirement: S-025
/// Requirement: L-003
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_echo_with_other_data_is_not_understood() -> Result<(), Failure> {
    let test = test_name!("an_echo_with_other_data_is_not_understood");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let answers: [(&[u8], bool); 5] =
        [(b"ping", true), (b"pinG", false), (b"pin", false), (b"ping!", false), (b"", false)];
    for (data, same) in answers {
        let (status, exchange) = stand.echo(ASKER, ANSWERER, b"ping")?;
        stand.sent("cpb_protocols_send_echo", status)?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        stand.answers_plainly(ECHO, &Message::response(exchange, data))?;
        let ended = stand.outcome(ASKER, exchange)?;
        let expected =
            if same { Outcome::CPB_EXCHANGE_OUTCOME_ECHO } else { Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD };
        stand.check(
            &["S-025", "L-003"],
            "4",
            &format!("{data:02x?} in answer to the echo of \"ping\" has the outcome {expected:?}"),
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), expected),
        )?;
    }
    stand.finish()
}

/// The time of an echo is known after one copy and is that between the request and the response; after two
/// copies it is not known.
///
/// Requirement: P-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_time_of_an_echo_is_known_after_one_copy() -> Result<(), Failure> {
    let test = test_name!("the_time_of_an_echo_is_known_after_one_copy");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let position = stand.position(ASKER)?;
    for copies in [1, 2] {
        let (status, exchange) = stand.echo(ASKER, ANSWERER, b"ping")?;
        stand.sent("cpb_protocols_send_echo", status)?;
        stand.settle()?;
        for _ in 1..copies {
            stand.sends_again(exchange)?;
            stand.settle()?;
        }
        let began = stand.world.now;
        stand.world.tell_time(position, began.saturating_add(ONE_WAY_TIME))?;
        stand.answers_plainly(ECHO, &Message::response(exchange, b"ping"))?;
        let ended = stand.outcome(ASKER, exchange)?;
        let elapsed = stand.world.now.saturating_sub(began);
        let time = ended.as_ref().and_then(|ended| ended.round_trip_time);
        stand.check(
            &["P-035"],
            "4",
            "the time of an exchange with one copy is at least the time that passed, and with two it is not measured",
            &format!("{copies} copies, {time:?} of {elapsed} ms: {}", told_outcome(ended.as_ref())),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_ECHO)
                && if copies == 1 { time.is_some_and(|time| time >= ONE_WAY_TIME) } else { time.is_none() },
        )?;
    }
    stand.finish()
}

/// A device that only asks for echoes and receipts answers neither, and still learns the answers of others.
///
/// Requirement: S-018
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_that_only_asks_answers_nothing() -> Result<(), Failure> {
    let test = test_name!("a_device_that_only_asks_answers_nothing");
    let mut setup = everything();
    setup.echo = Some(false);
    setup.receipt = Some(false);
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    for (number, (protocol, body)) in (1..).zip([(ECHO, vec![1]), (TRANSFER_RECEIPT, vec![0; 12])]) {
        let request = stand.plain_request(ASKER, ANSWERER, number, 1, &body)?;
        let answers = stand.asks(protocol, &request)?;
        stand.check(
            &["S-018"],
            "3.6",
            &format!("a request in the protocol {protocol:#06x} is not answered"),
            &told(&answers),
            answers.is_empty(),
        )?;
    }
    let (status, exchange) = stand.echo(ANSWERER, ASKER, b"ping")?;
    stand.sent("cpb_protocols_send_echo", status)?;
    stand.settle()?;
    stand.plain_message(ASKER, ANSWERER, ECHO, &Message::response(exchange, b"ping"))?;
    let ended = stand.outcome(ANSWERER, exchange)?;
    stand.check(
        &["P-010"],
        "3.5, 4",
        "its own echo is answered",
        &told_outcome(ended.as_ref()),
        ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_ECHO),
    )?;
    stand.finish()
}

/// The library asks the answerer about a transfer: the receipt.
fn receipt_of(stand: &mut Stand, transfer: TransferName) -> Result<Option<Ended>, Failure> {
    let (status, exchange) = stand.ask_receipt(ASKER, ANSWERER, transfer)?;
    stand.sent("cpb_protocols_request_receipt", status)?;
    stand.settle()?;
    stand.outcome(ASKER, exchange)
}

/// Checks the receipt of a transfer between two devices of the library.
fn receipt_is(
    stand: &mut Stand,
    transfer: TransferName,
    rows: &[&str],
    when: &str,
    allowed: &[Receipt],
) -> Result<(), Failure> {
    let ended = receipt_of(stand, transfer)?;
    stand.check(
        rows,
        "6.1, 6.2",
        &format!("{when} the receipt is one of {allowed:?}"),
        &told_outcome(ended.as_ref()),
        ended.is_some_and(|ended| {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RECEIPT && allowed.contains(&ended.receipt)
        }),
    )
}

/// The receipt of a transfer goes from incomplete to complete with its last missing packet, asked at any
/// time, and is unknown for a transfer the receiver has not seen.
///
/// Requirement: P-042
/// Requirement: P-043
/// Requirement: S-034
/// Requirement: S-036
/// Requirement: L-026
/// Requirement: L-027
/// Requirement: L-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_receipt_follows_the_transfer() -> Result<(), Failure> {
    let test = test_name!("a_receipt_follows_the_transfer");
    let mut stand = Stand::both(test, SEED)?;
    let (status, lost) = stand.open_transfer(ASKER, ANSWERER, 1, FILES)?;
    stand.sent("cpb_protocols_open_transfer", status)?;
    stand.take_from(ASKER)?;
    receipt_is(&mut stand, lost, &["L-028", "P-042"], "whose setup packet was lost", &[UNKNOWN])?;
    let (status, transfer) = stand.open_transfer(ASKER, ANSWERER, 3, FILES)?;
    stand.sent("cpb_protocols_open_transfer", status)?;
    let state = stand.state(ASKER)?;
    stand.check(
        &["S-036"],
        "6.1",
        "a transfer is named by the boot count of its sender, the group state and its number",
        &format!("{transfer:?}"),
        transfer.boot_count == state.boot_count
            && transfer.group_state_number == state.group_state_number
            && transfer.transfer_number != 0,
    )?;
    stand.settle()?;
    receipt_is(&mut stand, transfer, &["L-027", "P-042"], "with no data packet", &[INCOMPLETE])?;
    let number = transfer.transfer_number;
    stand.plain_packet((ASKER, ANSWERER), number, 1, false, b"one")?;
    stand.settle()?;
    stand.plain_packet((ASKER, ANSWERER), number, 2, false, b"two")?;
    let second = stand.take_from(ASKER)?;
    stand.plain_packet((ASKER, ANSWERER), number, 3, true, b"three")?;
    stand.settle()?;
    receipt_is(&mut stand, transfer, &["L-027"], "with the last packet and without the second", &[INCOMPLETE])?;
    stand.deliver_in_order(ANSWERER, &second)?;
    receipt_is(&mut stand, transfer, &["L-026", "P-043", "S-034"], "with every packet", &[COMPLETE])?;
    receipt_is(&mut stand, transfer, &["L-026", "P-043"], "asked again", &[COMPLETE])?;
    let next = TransferName { transfer_number: number.saturating_add(1000), ..transfer };
    let other_state = TransferName { group_state_number: transfer.group_state_number.saturating_add(1), ..transfer };
    let other_session = TransferName { boot_count: transfer.boot_count.saturating_sub(1), ..transfer };
    for name in [next, other_state, other_session] {
        receipt_is(&mut stand, name, &["L-028", "S-036"], "with another number, group state or session", &[UNKNOWN])?;
    }
    stand.finish()
}

/// What the receiver may forget, and what it must not call complete: a transfer cut short, one of an earlier
/// session, one its application does not want.
///
/// Requirement: L-028
/// Requirement: P-005
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_transfer_cut_short_is_never_complete() -> Result<(), Failure> {
    let test = test_name!("a_transfer_cut_short_is_never_complete");
    let mut stand = Stand::both(test, SEED)?;
    for step in ["a new group state", "a new session of the sender", "a new session of the receiver"] {
        let (status, whole) = stand.open_transfer(ASKER, ANSWERER, 1, FILES)?;
        stand.sent("cpb_protocols_open_transfer", status)?;
        stand.plain_packet((ASKER, ANSWERER), whole.transfer_number, 1, true, b"all")?;
        let (status, cut) = stand.open_transfer(ASKER, ANSWERER, 2, FILES)?;
        stand.sent("cpb_protocols_open_transfer", status)?;
        stand.plain_packet((ASKER, ANSWERER), cut.transfer_number, 1, false, b"half")?;
        stand.settle()?;
        match step {
            "a new group state" => {
                stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(step.as_bytes())])?;
            }
            "a new session of the sender" => stand.new_session(ASKER)?,
            _ => stand.new_session(ANSWERER)?,
        }
        receipt_is(&mut stand, cut, &["L-028", "P-005"], &format!("after {step} a transfer cut short:"), &[UNKNOWN])?;
        receipt_is(
            &mut stand,
            whole,
            &["L-026", "L-028"],
            &format!("after {step} a transfer that was whole:"),
            &[COMPLETE, UNKNOWN],
        )?;
    }
    let (status, unwanted) = stand.open_transfer(ASKER, ANSWERER, 2, FILES)?;
    stand.sent("cpb_protocols_open_transfer", status)?;
    stand.plain_packet((ASKER, ANSWERER), unwanted.transfer_number, 1, false, b"half")?;
    stand.settle()?;
    let status = stand.discard_transfer(ANSWERER, ASKER, unwanted.transfer_number)?;
    stand.check(&[], "6.1", "an open transfer can be discarded", &format!("{status:?}"), status == OK)?;
    receipt_is(&mut stand, unwanted, &["L-028"], "of a transfer the receiver discarded", &[UNKNOWN])?;
    let status = stand.discard_transfer(ANSWERER, ASKER, unwanted.transfer_number.saturating_add(1000))?;
    let not_held = cpb_protocols_status::CPB_PROTOCOLS_STATUS_NOT_HELD;
    stand.check(&[], "6.1", "one that is not open cannot", &format!("{status:?}"), status == not_held)?;
    stand.finish()
}

/// A device learns nothing of the transfers of another: a name that fits one of them, and none of its own, is
/// unknown. Its request is a transfer of its own too, and members can have the same boot count, so the other
/// member first sends more transfers than it does.
///
/// Requirement: S-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_receipt_is_only_about_transfers_of_the_requester() -> Result<(), Failure> {
    let test = test_name!("a_receipt_is_only_about_transfers_of_the_requester");
    let mut stand = Stand::new(test, SEED, vec![None, Some(everything()), None])?;
    for _ in 0..EARLIER_TRANSFERS {
        stand.plain_payloads((THIRD, ANSWERER), FILES, 1, &[b"earlier".to_vec()])?;
        stand.settle()?;
    }
    let whole = stand.plain_payloads((THIRD, ANSWERER), FILES, 1, &[b"mine".to_vec()])?;
    stand.settle()?;
    let begun = stand.plain_open(THIRD, ANSWERER, FILES, 2)?;
    stand.settle()?;
    let state = stand.state(THIRD)?;
    let expected =
        [(THIRD, whole, COMPLETE), (ASKER, whole, UNKNOWN), (THIRD, begun, INCOMPLETE), (ASKER, begun, UNKNOWN)];
    for (question, (asker, transfer_number, receipt)) in (1..).zip(expected) {
        let name = TransferName {
            boot_count: state.boot_count,
            group_state_number: state.group_state_number,
            transfer_number,
        };
        let request = stand.plain_request(asker, ANSWERER, question, 1, &name.write())?;
        let own = stand.plain_message(asker, ANSWERER, TRANSFER_RECEIPT, &Message::Request(request.clone()))?;
        if asker == ASKER && own >= whole {
            return Err(Failure::from(format!(
                "{test}: the transfer {own} of the asker can have the name it asks for"
            )));
        }
        let answers = stand.plain_messages(asker)?;
        let value = u8::try_from(receipt.0).unwrap_or_default();
        stand.check(
            &["S-035"],
            "6.2",
            &format!("member {asker} gets {receipt:?} for the transfer {transfer_number} of member {THIRD}"),
            &told(&answers),
            answers == [Message::response(request.exchange, &[value])],
        )?;
    }
    stand.finish()
}

/// A receipt with a value that is not defined is read as unknown, one with bytes after it by its first byte,
/// and one without a value is not understood.
///
/// Requirement: S-033
/// Requirement: P-001
/// Requirement: L-003
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_unknown_receipt_value_is_read_as_unknown() -> Result<(), Failure> {
    let test = test_name!("an_unknown_receipt_value_is_read_as_unknown");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let cases: [(&[u8], Option<Receipt>); 9] = [
        (&[1], Some(COMPLETE)),
        (&[2], Some(INCOMPLETE)),
        (&[3], Some(UNKNOWN)),
        (&[0], Some(UNKNOWN)),
        (&[4], Some(UNKNOWN)),
        (&[0xFF], Some(UNKNOWN)),
        (&[1, 0xFF, 0xFF], Some(COMPLETE)),
        (&[2, 0], Some(INCOMPLETE)),
        (&[], None),
    ];
    for (body, expected) in cases {
        let (status, exchange) = stand.ask_receipt(ASKER, ANSWERER, TransferName::default())?;
        stand.sent("cpb_protocols_request_receipt", status)?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        stand.answers_plainly(TRANSFER_RECEIPT, &Message::response(exchange, body))?;
        let ended = stand.outcome(ASKER, exchange)?;
        let held = ended.as_ref().is_some_and(|ended| match expected {
            Some(receipt) => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RECEIPT && ended.receipt == receipt,
            None => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD,
        });
        stand.check(
            &["S-033", "P-001"],
            "2.3, 6.1",
            &format!("the body {body:02x?} is read as {expected:?}"),
            &told_outcome(ended.as_ref()),
            held,
        )?;
    }
    stand.finish()
}

/// A request of a later version of the document, with fields after those defined, is read by those it knows.
///
/// Requirement: P-001
/// Requirement: P-002
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fields_added_to_a_request_for_a_receipt_are_skipped() -> Result<(), Failure> {
    let test = test_name!("fields_added_to_a_request_for_a_receipt_are_skipped");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let number = stand.plain_payloads((ASKER, ANSWERER), FILES, 1, &[b"file".to_vec()])?;
    stand.settle()?;
    let state = stand.state(ASKER)?;
    let name = TransferName {
        boot_count: state.boot_count,
        group_state_number: state.group_state_number,
        transfer_number: number,
    };
    let body = [name.write(), vec![0xAA; 7]].concat();
    let request = stand.plain_request(ASKER, ANSWERER, 1, 1, &body)?;
    let answers = stand.asks(TRANSFER_RECEIPT, &request)?;
    stand.check(
        &["P-001", "P-002"],
        "2.3",
        "the name is read, the bytes after it are skipped, and the answer has no byte after its own field",
        &told(&answers),
        answers == [Message::response(request.exchange, &[1])],
    )?;
    stand.finish()
}

/// The transfer of a notification has a name too, by which its receipt is asked; a receipt is never sent
/// unasked.
///
/// Requirement: S-037
/// Requirement: L-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_notification_has_a_receipt_when_asked() -> Result<(), Failure> {
    let test = test_name!("a_notification_has_a_receipt_when_asked");
    let mut stand = Stand::both(test, SEED)?;
    let (status, id) = stand.notify(ASKER, ANSWERER, LAMP, b"news")?;
    stand.sent("cpb_protocols_send_notification", status)?;
    stand.settle()?;
    let events = stand.events(ASKER)?;
    stand.check(&["S-037"], "6.2", "no receipt comes unasked", &format!("{events:?}"), events.is_empty())?;
    let (status, name) = stand.notification_transfer(ASKER, id)?;
    stand.check(
        &[],
        "6",
        "the transfer of a notification has a name",
        &format!("{status:?} {name:?}"),
        status == OK,
    )?;
    let ended = receipt_of(&mut stand, name)?;
    let receipt = ended.as_ref().map(|ended| ended.receipt);
    stand.check(
        &["L-026"],
        "6.1, 6.2",
        "the receipt of a notification that was taken is complete, or unknown, which is always allowed",
        &told_outcome(ended.as_ref()),
        receipt == Some(COMPLETE) || receipt == Some(UNKNOWN),
    )?;
    stand.check_recommended(
        &["L-026"],
        "6",
        "the receipt of a notification just taken is complete",
        &format!("{receipt:?}"),
        receipt == Some(COMPLETE),
    )?;
    let (status, _) = stand.notification_transfer(ASKER, ExchangeId::new(id.boot_count, u32::MAX))?;
    let not_held = cpb_protocols_status::CPB_PROTOCOLS_STATUS_NOT_HELD;
    stand.check(&[], "6", "a notification that was never sent has none", &format!("{status:?}"), status == not_held)?;
    stand.finish()
}

/// A later transfer that is taken whole does not make the core forget an earlier one that is still wanted.
///
/// Requirement: P-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_earlier_transfer_that_is_wanted_is_not_forgotten() -> Result<(), Failure> {
    let test = test_name!("an_earlier_transfer_that_is_wanted_is_not_forgotten");
    let mut stand = Stand::both(test, SEED)?;
    let (status, file) = stand.open_transfer(ASKER, ANSWERER, 2, FILES)?;
    stand.sent("cpb_protocols_open_transfer", status)?;
    stand.plain_packet((ASKER, ANSWERER), file.transfer_number, 1, false, b"half")?;
    stand.settle()?;
    for _ in 0..3 {
        let (status, exchange) = stand.echo(ASKER, ANSWERER, b"ping")?;
        stand.sent("cpb_protocols_send_echo", status)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["P-034"],
            "4",
            "an exchange after it is answered",
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_ECHO),
        )?;
        receipt_is(&mut stand, file, &["P-047"], "of the transfer that is still open", &[INCOMPLETE])?;
    }
    let mark = stand.world.mark();
    stand.plain_packet((ASKER, ANSWERER), file.transfer_number, 2, true, b"rest")?;
    stand.settle()?;
    let receiver = cpb_simulator::Participant::Device(stand.position(ANSWERER)?);
    let accepted = cpb_sys::cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED;
    let taken = stand.world.events_since(receiver, mark).iter().filter(|event| event.kind == accepted).count();
    stand.check(
        &["P-047"],
        "7.3",
        "the last packet of the earlier transfer is accepted after later ones were taken whole",
        &format!("{taken} packets accepted"),
        taken == 1,
    )?;
    receipt_is(&mut stand, file, &["P-047", "L-026"], "of the transfer once it is whole", &[COMPLETE])?;
    stand.finish()
}
