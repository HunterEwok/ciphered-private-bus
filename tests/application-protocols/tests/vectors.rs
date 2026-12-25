// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The message vectors of `vectors/application-protocols/`: what the second reader and the library do with
//! each.

use std::path::PathBuf;

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_notifications_taken, cpb_request_mode};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, Description, ECHO, EXCHANGE_HEADER_LENGTH, Entry, ExchangeId, Message, Reader, Request,
    TRANSFER_RECEIPT, TransferName, code, description_request, from_hex, hex, kind, packet_count, packets,
};
use cpb_application_protocols_tests::protocols::{Definition, Detail, ModeRule, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, told, told_outcome};
use cpb_application_protocols_tests::stand::{LAMP, Stand, everything, lamp};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::json::{self, Value};
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::World;

/// The seed of every run in this file.
const SEED: u64 = 0x5645_4354;
/// The section whose cases have bytes that a later version added after the fields.
const ADDED_FIELDS: &str = "2.3";
/// The receipts by their names in the file.
const RECEIPTS: [&str; 3] = ["complete", "incomplete", "unknown"];

type Outcome = cpb_exchange_outcome;

/// What a receiver does with a vector.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fate {
    /// It takes the message, whose fields are these.
    Accept(Box<Message>),
    /// It discards it without an answer.
    Discard,
    /// The responder answers `malformed_request`.
    MalformedRequest,
    /// The outcome of the exchange is "response not understood".
    NotUnderstood,
}

/// One vector.
#[derive(Clone, Debug)]
struct Vector {
    id: String,
    section: String,
    protocol: u16,
    bytes: Vec<u8>,
    fate: Fate,
    /// The receiver ignores the diagnostic of this error.
    ignores_diagnostic: bool,
}

fn text(value: &Value, name: &str) -> Result<String, Failure> {
    let found = value.get(name).and_then(Value::as_text);
    found.map(str::to_owned).ok_or_else(|| Failure::from(format!("no text {name:?} in a vector")))
}

fn number<Number: TryFrom<i128>>(value: &Value, name: &str) -> Result<Number, Failure> {
    let found = value.get(name).and_then(Value::as_number).and_then(|number| Number::try_from(number).ok());
    found.ok_or_else(|| Failure::from(format!("no number {name:?} in a vector")))
}

fn list<'a>(value: &'a Value, name: &str) -> Result<&'a [Value], Failure> {
    value.get(name).and_then(Value::as_array).ok_or_else(|| Failure::from(format!("no list {name:?} in a vector")))
}

/// The bytes of a body from its fields in the file.
fn body_of(protocol: u16, body: &Value) -> Result<Vec<u8>, Failure> {
    if let Some(name) = body.as_text() {
        if protocol != TRANSFER_RECEIPT {
            return Ok(from_hex(name)?);
        }
        let value = (1_u8..).zip(RECEIPTS).find(|(_, receipt)| *receipt == name);
        return value.map(|(value, _)| vec![value]).ok_or_else(|| Failure::from("no such receipt"));
    }
    if body.get("transfer_number").is_some() {
        let name = TransferName {
            boot_count: number(body, "boot_count")?,
            group_state_number: number(body, "group_state_number")?,
            transfer_number: number(body, "transfer_number")?,
        };
        return Ok(name.write());
    }
    if body.get("asked").is_some() {
        let asked = list(body, "asked")?.iter().filter_map(Value::as_number);
        let asked: Vec<u16> = asked.filter_map(|number| u16::try_from(number).ok()).collect();
        return Ok(description_request(&asked));
    }
    let mut entries = Vec::new();
    for entry in list(body, "protocols")? {
        let longest = number(entry, "max_transfer_length")?;
        entries.push(Entry::new(number(entry, "number")?, longest, &text(entry, "private_name")?));
    }
    let description = Description {
        manufacturer: text(body, "manufacturer")?.into_bytes(),
        model: text(body, "model")?.into_bytes(),
        software_version: text(body, "software_version")?.into_bytes(),
        entries,
        appearance: number(body, "appearance")?,
        os_name: text(body, "os_name")?.into_bytes(),
        os_version: text(body, "os_version")?.into_bytes(),
    };
    Ok(description.write())
}

/// The message of an accepted vector from its fields in the file.
fn message_of(protocol: u16, value: &Value) -> Result<Message, Failure> {
    let identifier = value.get("exchange").ok_or("a value without an exchange")?;
    let exchange = ExchangeId::new(number(identifier, "boot_count")?, number(identifier, "exchange_number")?);
    let body = || body_of(protocol, value.get("body").ok_or("a value without a body")?);
    Ok(match text(value, "kind")?.as_str() {
        "request" => Message::Request(Request {
            exchange,
            responder_boot_count: number(value, "responder_boot_count")?,
            max_response_length: number(value, "max_response_length")?,
            body: body()?,
        }),
        "response" => Message::Response { exchange, body: body()? },
        "notification" => Message::Notification { exchange, body: body()? },
        _ => {
            let diagnostic = value.get("diagnostic").and_then(Value::as_text).unwrap_or_default();
            Message::Error { exchange, code: number(value, "code")?, diagnostic: diagnostic.as_bytes().to_vec() }
        }
    })
}

/// Every vector of the file.
fn vectors() -> Result<Vec<Vector>, Failure> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/application-protocols/messages.json");
    let content = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let file = json::parse(&content).map_err(|error| format!("{error:?}"))?;
    let mut read = Vec::new();
    for vector in list(&file, "vectors")? {
        let protocol = number(vector, "application_protocol")?;
        let value = vector.get("value");
        let fate = match (text(vector, "outcome")?.as_str(), value) {
            ("accept", Some(value)) => Fate::Accept(Box::new(message_of(protocol, value)?)),
            ("discard", _) => Fate::Discard,
            ("malformed_request", _) => Fate::MalformedRequest,
            ("response_not_understood", _) => Fate::NotUnderstood,
            (other, _) => return Err(Failure::from(format!("the outcome {other:?}"))),
        };
        read.push(Vector {
            id: text(vector, "id")?,
            section: text(vector, "section")?,
            protocol,
            bytes: from_hex(&text(vector, "bytes")?)?,
            fate,
            ignores_diagnostic: value.and_then(|value| value.get("diagnostic")) == Some(&Value::Null),
        });
    }
    Ok(read)
}

/// What the second reader does with the bytes of a vector.
fn read_again(protocol: u16, bytes: &[u8]) -> Fate {
    let Ok(message) = Message::read(bytes) else {
        let whole_header = bytes.len() >= EXCHANGE_HEADER_LENGTH;
        let is_error = whole_header && bytes.first() == Some(&kind::ERROR);
        return if is_error { Fate::NotUnderstood } else { Fate::Discard };
    };
    let body_is_read = |body: &[u8]| match (protocol, &message) {
        (DEVICE_DESCRIPTION, Message::Request(_)) => {
            Reader::new(body).short_string().is_ok_and(|asked| asked.len() % size_of::<u16>() == 0)
        }
        (TRANSFER_RECEIPT, Message::Request(_)) => body.len() >= TransferName::default().write().len(),
        (DEVICE_DESCRIPTION, _) => Description::read(body).is_ok(),
        (TRANSFER_RECEIPT, _) => !body.is_empty(),
        _ => true,
    };
    match &message {
        Message::Request(request) if !body_is_read(&request.body) => Fate::MalformedRequest,
        Message::Response { body, .. } if !body_is_read(body) => Fate::NotUnderstood,
        Message::Notification { .. } if [ECHO, TRANSFER_RECEIPT].contains(&protocol) => Fate::Discard,
        Message::Notification { body, .. } if !body_is_read(body) => Fate::Discard,
        _ => Fate::Accept(Box::new(message)),
    }
}

/// Whether what the second reader does agrees with the file. The file has the fields of a message; what stands
/// after them, or was read as another value, the case is about.
fn agrees(vector: &Vector, read: &Fate) -> bool {
    match (&vector.fate, read) {
        (Fate::Accept(said), Fate::Accept(read)) => {
            let (said, read) = (said.write(), read.write());
            said == read
                || (vector.section == ADDED_FIELDS && read.starts_with(&said))
                || (vector.ignores_diagnostic && read.starts_with(&said))
                || (vector.protocol == TRANSFER_RECEIPT && said.len() == read.len())
        }
        (said, read) => said == read,
    }
}

/// The second reader of the tests does with every vector what the file says.
///
/// Requirement: P-001
/// Requirement: P-006
/// Requirement: P-038
/// Requirement: P-052
/// Requirement: S-039
/// Requirement: S-040
#[test]
fn the_second_reader_agrees_with_every_vector() -> Result<(), Failure> {
    let test = test_name!("the_second_reader_agrees_with_every_vector");
    let world = World::new(SEED);
    for vector in vectors()? {
        let read = read_again(vector.protocol, &vector.bytes);
        let claim = Claim {
            test,
            requirements: &["P-001", "P-006", "P-038", "P-052", "S-039", "S-040"],
            section: &format!("application-protocols.md {}", vector.section),
            expected: &format!("{}: {:?}", vector.id, vector.fate),
            strength: Strength::Required,
        };
        check(&world, claim, &format!("{read:?}"), agrees(&vector, &read))?;
    }
    Ok(())
}

/// Both devices take part in everything; the private protocol of the vectors has only idempotent requests, whose
/// bodies its application takes as they are, and gives a notification each time it comes.
fn taking_everything() -> Setup {
    let mut setup = everything();
    setup.definitions = vec![Definition {
        mode: ModeRule::Every(cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT),
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_EVERY,
        ..lamp()
    }];
    setup
}

/// Checks what a device with the library does with a request, a notification or a message it cannot read.
fn is_taken_unasked(stand: &mut Stand, vector: &Vector) -> Result<(), Failure> {
    stand.plain_payloads(
        (ASKER, ANSWERER),
        vector.protocol,
        packet_count(vector.bytes.len()),
        &packets(&vector.bytes),
    )?;
    stand.settle()?;
    let events = stand.events(ANSWERER)?;
    for event in &events {
        if matches!(event.detail, Detail::Request { .. }) {
            stand.answer(ANSWERER, event)?;
        }
    }
    stand.settle()?;
    let answers = stand.plain_messages(ASKER)?;
    let held = match &vector.fate {
        Fate::Discard => events.is_empty() && answers.is_empty(),
        Fate::MalformedRequest => {
            let asked = Message::read(&vector.bytes).map(|message| message.exchange())?;
            events.is_empty() && answers == [Message::error(asked, code::MALFORMED_REQUEST)]
        }
        Fate::NotUnderstood => false,
        Fate::Accept(message) => match (&**message, events.as_slice()) {
            (Message::Request(request), []) if vector.protocol == ECHO => {
                answers == [Message::response(request.exchange, &request.body)]
            }
            (Message::Request(request), []) => {
                matches!(answers.as_slice(), [Message::Response { exchange, .. }] if *exchange == request.exchange)
            }
            (Message::Request(request), [event]) => {
                matches!(&event.detail, Detail::Request { body, .. } if *body == request.body)
                    && event.exchange == request.exchange
                    && vector.protocol == LAMP
            }
            (Message::Notification { exchange, body }, [event]) => {
                event.exchange == *exchange
                    && answers.is_empty()
                    && match &event.detail {
                        Detail::Notification { body: given } => given == body,
                        Detail::Description(given) => given.write() == *body,
                        _ => false,
                    }
            }
            _ => false,
        },
    };
    stand.check(
        &["P-001", "P-006", "P-038", "P-052", "L-013", "S-039", "S-040"],
        &vector.section,
        &format!("{}, {}: {:?}", vector.id, hex(&vector.bytes), vector.fate),
        &format!("{events:?}; {}", told(&answers)),
        held,
    )
}

/// Checks the outcome a vector that answers gives to an exchange of the library, whose identifier takes the place
/// of that in the vector.
fn is_the_outcome(stand: &mut Stand, vector: &Vector) -> Result<(), Failure> {
    let data = match &vector.fate {
        Fate::Accept(message) => match &**message {
            Message::Response { body, .. } => body.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let (status, exchange) = match vector.protocol {
        ECHO => stand.echo(ASKER, ANSWERER, &data)?,
        DEVICE_DESCRIPTION => stand.ask_description(ASKER, ANSWERER, 2, &[])?,
        TRANSFER_RECEIPT => stand.ask_receipt(ASKER, ANSWERER, TransferName::default())?,
        protocol => stand.request(ASKER, ANSWERER, protocol, 2, b"ask")?,
    };
    stand.sent("a call that asks", status)?;
    stand.settle()?;
    stand.plain_messages(ANSWERER)?;
    let mut bytes = Message::response(exchange, &[]).write();
    if let (Some(place), Some(kind)) = (bytes.first_mut(), vector.bytes.first()) {
        *place = *kind;
    }
    bytes.extend(vector.bytes.iter().skip(EXCHANGE_HEADER_LENGTH));
    stand.plain_payloads((ANSWERER, ASKER), vector.protocol, packet_count(bytes.len()), &packets(&bytes))?;
    stand.settle()?;
    let ended = stand.outcome(ASKER, exchange)?;
    let held = ended.as_ref().is_some_and(|ended| match &vector.fate {
        Fate::Accept(message) => match &**message {
            Message::Error { code, .. } => {
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == *code
            }
            Message::Response { body, .. } => match vector.protocol {
                ECHO => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ECHO,
                DEVICE_DESCRIPTION => {
                    ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_DESCRIPTION && ended.description.write() == *body
                }
                TRANSFER_RECEIPT => {
                    ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RECEIPT
                        && body.first().map(|value| u32::from(*value)) == Some(ended.receipt.0)
                }
                _ => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && ended.response == *body,
            },
            _ => false,
        },
        Fate::NotUnderstood => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD,
        _ => false,
    });
    stand.check(
        &["P-001", "P-038", "P-052", "L-001", "L-002", "L-003", "S-021", "S-033", "S-039", "S-040"],
        &vector.section,
        &format!("{}, {}: {:?}", vector.id, hex(&vector.bytes), vector.fate),
        &told_outcome(ended.as_ref()),
        held,
    )
}

/// The library does with every vector what the file says.
///
/// Requirement: P-001
/// Requirement: P-006
/// Requirement: P-038
/// Requirement: P-052
/// Requirement: L-003
/// Requirement: L-013
/// Requirement: S-021
/// Requirement: S-033
/// Requirement: S-039
/// Requirement: S-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_does_what_every_vector_says() -> Result<(), Failure> {
    let test = test_name!("the_library_does_what_every_vector_says");
    let mut taking = Stand::plain_asker(test, SEED, taking_everything())?;
    let mut asking = Stand::plain_answerer(test, SEED, taking_everything())?;
    for vector in vectors()? {
        let answers = vector.bytes.len() >= EXCHANGE_HEADER_LENGTH
            && [Some(&kind::RESPONSE), Some(&kind::ERROR)].contains(&vector.bytes.first());
        if answers {
            is_the_outcome(&mut asking, &vector)?;
        } else {
            is_taken_unasked(&mut taking, &vector)?;
        }
    }
    taking.finish()?;
    asking.finish()
}
