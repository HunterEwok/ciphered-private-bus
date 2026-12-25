// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changed messages for a device with the library, from a device of another maker: requests, notifications
//! and answers of every protocol, each judged by the second reader of the messages.
//!
//! `CPB_FUZZ_INPUTS` sets the number of messages of each fuzzer and `CPB_FUZZ_SEED` which they are; a finding
//! begins with the two that repeat it.

use std::slice::from_ref;

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_request_mode, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, Description, ECHO, EXCHANGE_HEADER_LENGTH, Entry, ExchangeId, MAX_PAYLOAD_LENGTH, Message,
    Request, TRANSFER_RECEIPT, TransferName, code, description_request, hex, kind,
};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Detail, Ended, IDEMPOTENT, ProtocolsEvent};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, lamp_body, told, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, LAMP_NAME, SENSOR, Stand, everything};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::fuzz::{Watchdog, inputs, mutate, progress, run_seed, to_repeat};
use cpb_simulator::Random;

/// The seed the seeds of the runs come from, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x4655_5A5A;
/// The inputs one group takes, so that the history a run reads stays short.
const INPUTS_PER_GROUP: u64 = 40;
/// A value of the registry Appearance Values: a desk light.
const DESK_LIGHT: u16 = 0x0585;
/// The data an echo carries here.
const ECHO_DATA: &[u8] = b"ping";

type Outcome = cpb_exchange_outcome;

/// One of `items`.
fn one_of<'a, Item>(random: &mut Random, items: &'a [Item]) -> Option<&'a Item> {
    let position = random.below(u64::try_from(items.len()).unwrap_or(1));
    items.get(usize::try_from(position).unwrap_or_default())
}

/// A changed copy of one of `seeds`, short enough for one data packet.
fn changed(random: &mut Random, seeds: &[Vec<u8>]) -> Vec<u8> {
    let seed = one_of(random, seeds).cloned().unwrap_or_default();
    let mut bytes = if random.chance(1, 8) { seed } else { mutate(random, &seed, seeds).0 };
    bytes.truncate(MAX_PAYLOAD_LENGTH);
    bytes
}

/// Messages a device sends to another that did not ask it: the seeds of the first fuzzer.
fn unasked(asker: u32, responder: u32, number: u32) -> Vec<Vec<u8>> {
    let exchange = ExchangeId::new(asker, number);
    let request = |body: &[u8]| {
        let (responder_boot_count, max_response_length) = (responder, 1);
        Message::Request(Request { exchange, responder_boot_count, max_response_length, body: body.to_vec() })
    };
    let messages = [
        request(&lamp_body(AT_MOST_ONCE, b"on")),
        request(&lamp_body(IDEMPOTENT, b"on")),
        request(&description_request(&[LAMP, ECHO])),
        request(&TransferName { boot_count: asker, group_state_number: 1, transfer_number: 1 }.write()),
        Message::response(exchange, b"on"),
        Message::error(exchange, code::BUSY),
        Message::Notification { exchange, body: described().write() },
        Message::Notification { exchange, body: b"news".to_vec() },
    ];
    messages.iter().map(Message::write).collect()
}

/// A description with entries of both kinds.
fn described() -> Description {
    Description {
        manufacturer: b"Example".to_vec(),
        model: b"Switch".to_vec(),
        software_version: b"1.0".to_vec(),
        entries: vec![Entry::new(ECHO, 1, ""), Entry::new(LAMP, 2, LAMP_NAME)],
        appearance: DESK_LIGHT,
        os_name: b"linux".to_vec(),
        os_version: b"6.12".to_vec(),
    }
}

/// Whether the one event a device was given is what the second reader reads in `bytes`.
fn is_what_was_sent(event: &ProtocolsEvent, protocol: u16, read: &Message) -> bool {
    if event.protocol != protocol || event.exchange != read.exchange() {
        return false;
    }
    match (&event.detail, read) {
        (Detail::Request { mode, body, .. }, Message::Request(request)) => {
            let expected = match (protocol, request.body.first()) {
                (SENSOR, _) | (LAMP, Some(&IDEMPOTENT)) => Some(cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT),
                (LAMP, Some(&AT_MOST_ONCE)) => Some(cpb_request_mode::CPB_REQUEST_MODE_AT_MOST_ONCE),
                _ => None,
            };
            Some(*mode) == expected && *body == request.body
        }
        (Detail::Notification { body: given }, Message::Notification { body, .. }) => {
            [LAMP, SENSOR].contains(&protocol) && given == body
        }
        (Detail::Description(given), Message::Notification { body, .. }) => {
            protocol == DEVICE_DESCRIPTION && Description::read(body).as_ref() == Ok(given)
        }
        _ => false,
    }
}

/// A device given a changed message does what the second reader says of its bytes: it gives its application
/// the same request or notification, answers only a request, with the exchange of that request, and is silent
/// about anything that cannot be read.
///
/// Requirement: P-006
/// Requirement: P-016
/// Requirement: P-052
/// Requirement: S-001
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_messages_to_a_device() -> Result<(), Failure> {
    const PROTOCOLS: [u16; 6] = [LAMP, LAMP, SENSOR, ECHO, DEVICE_DESCRIPTION, TRANSFER_RECEIPT];
    let test = test_name!("fuzz_messages_to_a_device");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let mut given = 0;
    while given < total {
        let mut stand = Stand::plain_asker(test, random.next_u64(), everything())?;
        let (asker, responder) = (stand.state(ASKER)?.boot_count, stand.state(ANSWERER)?.boot_count);
        for input in given..total.min(given + INPUTS_PER_GROUP) {
            let seeds = unasked(asker, responder, u32::try_from(input).unwrap_or(u32::MAX));
            let bytes = changed(&mut random, &seeds);
            let protocol = one_of(&mut random, &PROTOCOLS).copied().unwrap_or(LAMP);
            let label = format!("{}: input {input}, protocol {protocol:#06x}, {}", to_repeat(seed, input), hex(&bytes));
            let (events, answers) = watchdog.watch(watchdog.too_long(test, "3", stand.world.seed, &label), || {
                stand.plain_payloads((ASKER, ANSWERER), protocol, 1, from_ref(&bytes))?;
                stand.settle()?;
                let events = stand.events(ANSWERER)?;
                Ok::<_, Failure>((events, stand.plain_messages(ASKER)?))
            })?;
            let read = Message::read(&bytes);
            let events_fit = match (events.as_slice(), &read) {
                ([], _) => true,
                ([event], Ok(read)) => is_what_was_sent(event, protocol, read),
                _ => false,
            };
            let answers_fit = match (answers.as_slice(), &read) {
                ([], _) => true,
                ([answer], Ok(Message::Request(request))) => answer.exchange() == request.exchange && events.is_empty(),
                _ => false,
            };
            stand.check(
                &["P-006", "P-016", "P-052", "S-001"],
                "3.2, 3.5, 3.6, 9.5",
                "the device gives and answers what the second reader reads in the message, or nothing",
                &format!("{label}, read as {read:?}: {events:?}; {}", told(&answers)),
                events_fit && answers_fit,
            )?;
            for event in &events {
                if matches!(event.detail, Detail::Request { .. }) {
                    stand.answer(ANSWERER, event)?;
                }
            }
            stand.settle()?;
            stand.plain_messages(ASKER)?;
        }
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        stand.finish_with_reused_identifiers()?;
    }
    Ok(())
}

/// What a requester is asked to do in the second fuzzer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Question {
    Lamp,
    Echo,
    Description,
    Receipt,
}

impl Question {
    const ALL: [Self; 4] = [Self::Lamp, Self::Echo, Self::Description, Self::Receipt];

    const fn protocol(self) -> u16 {
        match self {
            Self::Lamp => LAMP,
            Self::Echo => ECHO,
            Self::Description => DEVICE_DESCRIPTION,
            Self::Receipt => TRANSFER_RECEIPT,
        }
    }

    /// Asks it with the library.
    fn ask(self, stand: &mut Stand) -> Result<ExchangeId, Failure> {
        let (status, exchange) = match self {
            Self::Lamp => stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(IDEMPOTENT, b"on"))?,
            Self::Echo => stand.echo(ASKER, ANSWERER, ECHO_DATA)?,
            Self::Description => stand.ask_description(ASKER, ANSWERER, 1, &[])?,
            Self::Receipt => stand.ask_receipt(ASKER, ANSWERER, TransferName::default())?,
        };
        stand.sent("a call that asks", status)?;
        Ok(exchange)
    }

    /// The body of a good answer.
    fn answer(self) -> Vec<u8> {
        match self {
            Self::Lamp => b"done".to_vec(),
            Self::Echo => ECHO_DATA.to_vec(),
            Self::Description => described().write(),
            Self::Receipt => vec![1],
        }
    }

    /// Whether the outcome is what the body of the response says.
    fn is_answered(self, ended: &Ended, body: &[u8]) -> bool {
        let not_understood = ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD;
        match self {
            Self::Lamp => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && ended.response == body,
            Self::Echo if body == ECHO_DATA => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ECHO,
            Self::Echo => not_understood,
            Self::Description => Description::read(body).map_or(not_understood, |description| {
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_DESCRIPTION && ended.description == description
            }),
            Self::Receipt => {
                let receipt = match body.first() {
                    None => return not_understood,
                    Some(1) => cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_COMPLETE,
                    Some(2) => cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_INCOMPLETE,
                    Some(_) => cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_UNKNOWN,
                };
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RECEIPT && ended.receipt == receipt
            }
        }
    }
}

/// Whether what the requester has after `bytes` is what Section 3.5 says.
fn has_its_outcome(question: Question, exchange: ExchangeId, bytes: &[u8], ended: Option<&Ended>) -> bool {
    let kind = bytes.first().copied().unwrap_or_default();
    let header = Message::response(exchange, &[]).write();
    let named = bytes.get(1..EXCHANGE_HEADER_LENGTH) == header.get(1..);
    if !named || ![kind::RESPONSE, kind::ERROR].contains(&kind) {
        return ended.is_none();
    }
    let Some(ended) = ended else { return false };
    match Message::read(bytes) {
        Ok(Message::Response { body, .. }) => question.is_answered(ended, &body),
        Ok(Message::Error { code, .. }) => {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == code
        }
        _ => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD,
    }
}

/// A requester given a changed answer has the outcome that the second reader says of its bytes, or none.
///
/// Requirement: S-012
/// Requirement: P-014
/// Requirement: L-003
/// Requirement: P-052
/// Requirement: S-029
/// Requirement: S-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_answers_to_a_requester() -> Result<(), Failure> {
    let test = test_name!("fuzz_answers_to_a_requester");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let mut given = 0;
    while given < total {
        let mut stand = Stand::plain_answerer(test, random.next_u64(), everything())?;
        for input in given..total.min(given + INPUTS_PER_GROUP) {
            let question = one_of(&mut random, &Question::ALL).copied().unwrap_or(Question::Lamp);
            let exchange = question.ask(&mut stand)?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            let answer = Message::response(exchange, &question.answer()).write();
            let error = Message::Error { exchange, code: code::BUSY, diagnostic: b"later".to_vec() }.write();
            let bytes = changed(&mut random, &[answer.clone(), answer, error]);
            let label = format!("{}: input {input}, {question:?}, {}", to_repeat(seed, input), hex(&bytes));
            let events = watchdog.watch(watchdog.too_long(test, "3.5", stand.world.seed, &label), || {
                stand.plain_payloads((ANSWERER, ASKER), question.protocol(), 1, from_ref(&bytes))?;
                stand.settle()?;
                stand.events(ASKER)
            })?;
            let ends: Vec<&Ended> = events
                .iter()
                .filter(|event| event.exchange == exchange)
                .filter_map(|event| if let Detail::Ended(ended) = &event.detail { Some(&**ended) } else { None })
                .collect();
            stand.check(
                &["S-012", "P-014", "L-003", "P-052", "S-029", "S-033"],
                "3.5, 4, 5.1, 6.1",
                "the outcome is what the second reader says of the answer",
                &format!("{label}: {}", told_outcome(ends.first().copied())),
                ends.len() <= 1 && has_its_outcome(question, exchange, &bytes, ends.first().copied()),
            )?;
            if ends.is_empty() {
                stand.stop_waiting(ASKER, exchange)?;
            }
            stand.plain_messages(ANSWERER)?;
        }
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        stand.finish()?;
    }
    Ok(())
}

/// Transfers of another form are left to the application, whatever they carry.
///
/// Requirement: P-006
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn transfers_of_another_form_are_not_read() -> Result<(), Failure> {
    let test = test_name!("transfers_of_another_form_are_not_read");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let (asker, responder) = (stand.state(ASKER)?.boot_count, stand.state(ANSWERER)?.boot_count);
    for bytes in unasked(asker, responder, 1) {
        stand.plain_payloads((ASKER, ANSWERER), FILES, 1, from_ref(&bytes))?;
        stand.settle()?;
        let (events, answers) = (stand.events(ANSWERER)?, stand.plain_messages(ASKER)?);
        stand.check(
            &[],
            "3.6",
            "a transfer of another form brings no event of the library and no answer",
            &format!("{}: {events:?}; {}", hex(&bytes), told(&answers)),
            events.is_empty() && answers.is_empty(),
        )?;
    }
    stand.finish()
}
