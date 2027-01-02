// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The vectors of `vectors/application-protocols/object-transfer.json`: what the second reader and the library do
//! with each; and the examples of object-transfer.md Appendix A, byte for byte, with the library on either side.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_object_result};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, code, from_hex, hex};
use cpb_application_protocols_tests::object_calls::{
    Offer, hash_length, object_hash, read_application_data, read_offer_answer,
};
use cpb_application_protocols_tests::object_scenes::{Held, Shelf, StepKind, says_what_is_asked, with_objects};
use cpb_application_protocols_tests::objects::{
    ApplicationData, Asked, OBJECT_NOT_AVAILABLE, OBJECT_TRANSFER, answer, ending, fits_the_range, range_body,
    read_range_body,
};
use cpb_application_protocols_tests::protocols::{Detail, Ended};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, told, told_outcome};
use cpb_application_protocols_tests::stand::{OK, Stand, suite_of_the_run};
use cpb_application_protocols_tests::test_name;
use cpb_application_protocols_tests::vector_files::{list, number, text, vector_file};
use cpb_application_protocols_tests::wire::Taken;
use cpb_conformance::json::Value;
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::World;

/// The seed of every run in this file.
const SEED: u64 = 0x4F56_4543;
/// The object of Appendix A, and how much of it the recipient of A.2 has.
const CONTENT: &[u8] = b"Hello from the lamp.\n";
const CONTENT_LENGTH: u64 = 21;
const STORED: usize = 6;
/// The boot counts of Appendix A, its first exchange number and the range of A.2.
const ASKER_BOOT_COUNT: u32 = 7;
const ANSWERER_BOOT_COUNT: u32 = 3;
const FIRST_EXCHANGE: u32 = 50;
const ONE_PACKET: u32 = 1007;
/// The longest range that a device of these tests asks for.
const LONGEST_RANGE: u32 = 4079;
/// The rows of every vector of a message and of every vector of application data.
const MESSAGE_ROWS: [&str; 5] = ["OP-002", "OS-002", "OS-014", "OL-032", "OL-033"];
const DATA_ROWS: [&str; 2] = ["OS-042", "OL-036"];

type Outcome = cpb_exchange_outcome;

/// What a receiver does with a message: the outcome by its name in the file, and the body it reads.
type Fate = (String, Option<Vec<u8>>);

/// One vector of a message.
#[derive(Clone, Debug)]
struct Vector {
    id: String,
    section: String,
    hash_length: usize,
    /// The request a response or an error answers.
    answers: Option<Asked>,
    bytes: Vec<u8>,
    fate: Fate,
}

/// The value of a registry by its name in the file.
fn value_of(names: &[&str], name: &str) -> Result<u8, Failure> {
    let found = (1_u8..).zip(names).find(|(_, known)| **known == name);
    found.map(|(value, _)| value).ok_or_else(|| Failure::from(format!("no value is called {name}")))
}

/// A request from its fields in the file.
fn asked_of(body: &Value) -> Result<Asked, Failure> {
    let object = from_hex(&text(body, "object")?)?;
    Ok(match text(body, "operation")?.as_str() {
        "offer" => Asked::Offer {
            object,
            object_length: number(body, "object_length")?,
            name: text(body, "name")?.into_bytes(),
            media_type: text(body, "media_type")?.into_bytes(),
        },
        "read" => Asked::Read { object, offset: number(body, "offset")?, length: number(body, "length")? },
        _ => Asked::Ended { object, result: value_of(&["stored", "mismatch", "abandoned"], &text(body, "result")?)? },
    })
}

/// The bytes of the body of an accepted message from its fields in the file.
fn body_of(value: &Value) -> Result<Vec<u8>, Failure> {
    let Some(body) = value.get("body") else { return Ok(Vec::new()) };
    if body.get("operation").is_some() {
        return Ok(asked_of(body)?.write());
    }
    if body.get("answer").is_some() {
        let answers = ["noted", "stored_already", "declined", "too_long"];
        return Ok(vec![value_of(&answers, &text(body, "answer")?)?]);
    }
    if body.get("data").is_some() {
        return Ok(range_body(number(body, "object_length")?, &from_hex(&text(body, "data")?)?));
    }
    Ok(Vec::new())
}

/// Every vector of a message.
fn message_vectors() -> Result<Vec<Vector>, Failure> {
    let file = vector_file("object-transfer.json")?;
    let read = list(&file, "messages")?.iter().map(|vector| {
        Ok(Vector {
            id: text(vector, "id")?,
            section: text(vector, "section")?,
            hash_length: number(vector, "hash_length")?,
            answers: vector.get("answers").map(asked_of).transpose()?,
            bytes: from_hex(&text(vector, "bytes")?)?,
            fate: (text(vector, "outcome")?, vector.get("value").map(body_of).transpose()?),
        })
    });
    read.collect()
}

/// What the second reader does with the bytes of a vector.
fn read_again(vector: &Vector) -> Fate {
    let refused = |outcome: &str| (outcome.to_owned(), None);
    let accepted = |body: Vec<u8>| ("accept".to_owned(), Some(body));
    match (Message::read(&vector.bytes), &vector.answers) {
        (Ok(Message::Request(request)), _) => match Asked::read(&request.body, vector.hash_length) {
            Ok(Asked::Ended { object, result }) if result == 0 || result > ending::ABANDONED => {
                accepted(Asked::Ended { object, result: ending::ABANDONED }.write())
            }
            Ok(asked) => accepted(asked.write()),
            Err(code::NOT_SUPPORTED) => refused("not_supported"),
            Err(_) => refused("malformed_request"),
        },
        (Ok(Message::Error { .. }), _) => accepted(Vec::new()),
        (Ok(Message::Response { body, .. }), Some(Asked::Offer { .. })) => match body.first() {
            Some(value) if (answer::NOTED..=answer::TOO_LONG).contains(value) => accepted(vec![*value]),
            Some(_) => accepted(vec![answer::NOTED]),
            None => refused("response_not_understood"),
        },
        (Ok(Message::Response { body, .. }), Some(Asked::Read { offset, length, .. })) => {
            let fits = read_range_body(&body)
                .is_ok_and(|(object_length, data)| fits_the_range(*offset, *length, object_length, data.len()));
            if fits { accepted(body) } else { refused("response_not_understood") }
        }
        (Ok(Message::Response { body, .. }), _) if body.is_empty() => accepted(body),
        (Ok(Message::Response { .. }), _) => refused("response_not_understood"),
        _ => refused("discard"),
    }
}

/// The second reader of the tests does with every vector what the file says.
///
/// Requirement: OP-002
/// Requirement: OS-002
/// Requirement: OS-014
/// Requirement: OL-032
/// Requirement: OL-033
/// Requirement: OS-042
/// Requirement: OL-036
#[test]
fn the_second_reader_agrees_with_every_vector() -> Result<(), Failure> {
    let test = test_name!("the_second_reader_agrees_with_every_vector");
    let world = World::new(SEED);
    let agrees = |rows: &[&str], section: &str, expected: &str, read: &str, held: bool| {
        let strength = Strength::Required;
        check(&world, Claim { test, requirements: rows, section, expected, strength }, read, held)
    };
    for vector in message_vectors()? {
        let (section, read) = (format!("object-transfer.md {}", vector.section), read_again(&vector));
        let expected = format!("{}: {:?}", vector.id, vector.fate);
        agrees(&MESSAGE_ROWS, &section, &expected, &format!("{read:?}"), read == vector.fate)?;
    }
    for (id, bytes, data) in data_vectors()? {
        let (read, expected) = (ApplicationData::read(&bytes).ok(), format!("{id}: {data:?}"));
        agrees(&DATA_ROWS, "object-transfer.md 6.1", &expected, &format!("{read:?}"), read == data)?;
    }
    Ok(())
}

/// A vector of application data: its name, its bytes and the data, or none where they are malformed.
type DataVector = (String, Vec<u8>, Option<ApplicationData>);

/// Every vector of application data.
fn data_vectors() -> Result<Vec<DataVector>, Failure> {
    let file = vector_file("object-transfer.json")?;
    let read = list(&file, "application_data")?.iter().map(|vector| {
        let data = vector.get("value").map(|value| {
            let entries = list(value, "entries")?
                .iter()
                .map(|entry| Ok((text(entry, "name")?.into_bytes(), from_hex(&text(entry, "value")?)?)));
            let entries = entries.collect::<Result<Vec<_>, Failure>>()?;
            Ok::<_, Failure>(ApplicationData { salt: from_hex(&text(value, "salt")?)?, entries })
        });
        Ok((text(vector, "id")?, from_hex(&text(vector, "bytes")?)?, data.transpose()?))
    });
    read.collect()
}

/// Checks what a device with the library does with a request or a notification.
fn is_taken_unasked(stand: &mut Stand, vector: &Vector) -> Result<(), Failure> {
    stand.plain_bytes(ASKER, ANSWERER, OBJECT_TRANSFER, &vector.bytes)?;
    let events = stand.events(ANSWERER)?;
    let answers = stand.plain_messages(ASKER)?;
    let refused = |code| {
        let asked = Message::read(&vector.bytes).map(|message| message.exchange());
        events.is_empty() && asked.is_ok_and(|asked| answers == [Message::error(asked, code)])
    };
    let held = match (vector.fate.0.as_str(), events.as_slice()) {
        ("accept", [event]) => {
            let (request, given) = stand.asked_object(ANSWERER, event)?;
            stand.refuse(ANSWERER, event, code::BUSY, None)?;
            stand.settle()?;
            stand.plain_messages(ASKER)?;
            let body = vector.fate.1.clone().unwrap_or_default();
            let asked = Asked::read(&body, vector.hash_length);
            request > 0 && answers.is_empty() && asked.is_ok_and(|asked| says_what_is_asked(&given, &asked))
        }
        ("discard", []) => answers.is_empty(),
        ("not_supported", _) => refused(code::NOT_SUPPORTED),
        ("malformed_request", _) => refused(code::MALFORMED_REQUEST),
        _ => false,
    };
    stand.check_object(
        &MESSAGE_ROWS,
        &vector.section,
        &format!("{}, {}: {:?}", vector.id, hex(&vector.bytes), vector.fate),
        &format!("{events:?}; {}", told(&answers)),
        held,
    )
}

/// Asks with the library what the request `asked` asks: the exchange.
fn ask(stand: &mut Stand, asked: &Asked) -> Result<ExchangeId, Failure> {
    let (status, exchange) = match asked {
        Asked::Offer { object, object_length, .. } => {
            let offer = Offer { object, object_length: *object_length, name: None, media_type: None };
            stand.offer(ASKER, ANSWERER, &offer)?
        }
        Asked::Read { object, offset, length } => {
            let reading = stand.begin_reading(ASKER, object, u64::MAX, None)?;
            let mut reading = reading.map_err(|status| format!("cpb_object_reading_init returned {status:?}"))?;
            let stored = CONTENT.get(..usize::try_from(*offset).unwrap_or(usize::MAX)).ok_or("no such offset")?;
            if !stored.is_empty() {
                reading.take_stored(stored)?;
            }
            stand.ask_range((ASKER, ANSWERER), &mut reading, (*length).min(LONGEST_RANGE))?
        }
        Asked::Ended { object, .. } => {
            stand.send_result(ASKER, ANSWERER, object, cpb_object_result::CPB_OBJECT_RESULT_STORED)?
        }
    };
    stand.sent("a call that asks", status)?;
    stand.settle()?;
    stand.plain_messages(ANSWERER)?;
    Ok(exchange)
}

/// Whether an exchange of the library ended as the vector says.
fn has_the_outcome(vector: &Vector, ended: &Ended) -> bool {
    match (&vector.fate, Message::read(&vector.bytes)) {
        ((_, Some(_)), Ok(Message::Error { code, .. })) => {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == code
        }
        ((_, Some(body)), Ok(_)) => {
            let read = match &vector.answers {
                Some(Asked::Offer { .. }) => {
                    let (status, answer) = read_offer_answer(&ended.response);
                    status == OK && body.first().map(|value| u32::from(*value)) == Some(answer.0)
                }
                _ => ended.response == *body,
            };
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && read
        }
        _ => {
            vector.fate.0 == "response_not_understood" && ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD
        }
    }
}

/// The library does with every vector of a message what the file says, for the length of the hash of its cipher suite.
///
/// Requirement: OP-002
/// Requirement: OS-002
/// Requirement: OS-014
/// Requirement: OL-032
/// Requirement: OL-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_does_what_every_vector_says() -> Result<(), Failure> {
    let test = test_name!("the_library_does_what_every_vector_says");
    let mut taking = Stand::plain_asker(test, SEED, with_objects())?;
    let mut asking = Stand::plain_answerer(test, SEED, with_objects())?;
    let length = hash_length()?;
    for vector in message_vectors()?.into_iter().filter(|vector| vector.hash_length == length) {
        let Some(asked) = &vector.answers else {
            // The error of A.4 answers a read that the example does not write out.
            if !vector.id.ends_with("error") {
                is_taken_unasked(&mut taking, &vector)?;
            }
            continue;
        };
        let exchange = ask(&mut asking, asked)?;
        let header = Message::response(exchange, &[]).write();
        let after_kind = header.get(1..).unwrap_or_default();
        let (kind, rest) = (vector.bytes.get(..1), vector.bytes.get(header.len()..));
        let bytes = [kind.unwrap_or_default(), after_kind, rest.unwrap_or_default()].concat();
        asking.plain_bytes(ANSWERER, ASKER, OBJECT_TRANSFER, &bytes)?;
        let ended = asking.outcome(ASKER, exchange)?;
        asking.check_object(
            &MESSAGE_ROWS,
            &vector.section,
            &format!("{}, {}: {:?}", vector.id, hex(&vector.bytes), vector.fate),
            &told_outcome(ended.as_ref()),
            ended.as_ref().is_some_and(|ended| has_the_outcome(&vector, ended)),
        )?;
    }
    taking.finish()?;
    asking.finish()
}

/// The library reads the application data of every vector, and computes every object hash of its cipher suite.
///
/// Requirement: OS-001
/// Requirement: OS-038
/// Requirement: OS-042
/// Requirement: OL-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_reads_the_data_and_hashes_the_contents() -> Result<(), Failure> {
    let test = test_name!("the_library_reads_the_data_and_hashes_the_contents");
    let stand = Stand::plain_asker(test, SEED, with_objects())?;
    for (id, bytes, data) in data_vectors()? {
        let (status, read) = read_application_data(&bytes)?;
        stand.check_object(
            &DATA_ROWS,
            "6.1",
            &format!("{id}: {data:?}"),
            &format!("{status:?}: {read:?}"),
            (status == OK) == data.is_some() && read == data,
        )?;
    }
    let suite = suite_of_the_run()?.0;
    let mut hashed = 0;
    for vector in list(&vector_file("object-transfer.json")?, "object_hashes")? {
        if number::<u32>(vector, "cipher_suite")? != suite {
            continue;
        }
        let (content, object) = (from_hex(&text(vector, "content")?)?, from_hex(&text(vector, "object")?)?);
        let computed = object_hash(&content)?;
        hashed += 1;
        stand.check_object(
            &["OS-001", "OS-038"],
            "2.3, 6.1",
            &format!("{}: {}", text(vector, "id")?, hex(&object)),
            &hex(&computed),
            computed == object,
        )?;
    }
    let cases = "the file has object hashes for the cipher suite";
    stand.check_object(&["OS-001"], "2.3", cases, &format!("{hashed}"), hashed > 0)?;
    stand.finish()
}

/// The bytes of an example.
fn example(name: &str) -> Result<Vec<u8>, Failure> {
    let id = format!("example-{name}");
    let found = message_vectors()?.into_iter().find(|vector| vector.id == id);
    found.map(|vector| vector.bytes).ok_or_else(|| Failure::from(format!("no vector {id}")))
}

/// The object hash that the examples name, whatever the cipher suite of the run computes.
fn object_of_the_examples() -> Result<Vec<u8>, Failure> {
    match message_vectors()?.into_iter().find_map(|vector| vector.answers) {
        Some(Asked::Offer { object, .. }) => Ok(object),
        other => Err(Failure::from(format!("an offer expected, not {other:?}"))),
    }
}

/// The library answers the requests of Appendix A with the bytes that stand there.
///
/// Requirement: OE-001
/// Requirement: OE-002
/// Requirement: OE-003
/// Requirement: OE-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_answers_as_the_examples_say() -> Result<(), Failure> {
    let test = test_name!("the_library_answers_as_the_examples_say");
    let object = object_of_the_examples()?;
    if hash_length()? != object.len() {
        return Ok(());
    }
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    stand.reach_boot_count(ANSWERER, ANSWERER_BOOT_COUNT)?;
    stand.reach_boot_count(ASKER, ASKER_BOOT_COUNT)?;
    let shelf = Shelf(vec![Held { object: object.clone(), content: CONTENT.to_vec(), given: true }]);
    let mut read_again = Message::read(&example("a.2-request")?)?;
    if let Message::Request(request) = &mut read_again {
        request.exchange = ExchangeId::new(ASKER_BOOT_COUNT, FIRST_EXCHANGE + 3);
    }
    let exchanges = [
        ("OE-001", "A.1", example("a.1-request")?, example("a.1-response")?, &shelf),
        ("OE-002", "A.2", example("a.2-request")?, example("a.2-response")?, &shelf),
        ("OE-003", "A.3", example("a.3-request")?, example("a.3-response")?, &shelf),
        ("OE-004", "A.4", read_again.write(), example("a.4-error")?, &Shelf::default()),
    ];
    for (row, section, request, response, shelf) in exchanges {
        stand.plain_bytes(ASKER, ANSWERER, OBJECT_TRANSFER, &request)?;
        stand.serve_objects(ANSWERER, shelf)?;
        let taken: Vec<Vec<u8>> = stand.plain_taken(ASKER)?.iter().map(Taken::bytes).collect();
        let observed: Vec<String> = taken.iter().map(|bytes| hex(bytes)).collect();
        stand.check_object(
            &[row],
            section,
            &format!("the answer is {}", hex(&response)),
            &observed.join("; "),
            taken == [response],
        )?;
    }
    stand.finish()
}

/// The library sends the requests of Appendix A with the bytes that stand there and takes the answers as written.
///
/// Requirement: OE-001
/// Requirement: OE-002
/// Requirement: OE-003
/// Requirement: OE-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_asks_as_the_examples_say() -> Result<(), Failure> {
    let test = test_name!("the_library_asks_as_the_examples_say");
    let object = object_of_the_examples()?;
    if hash_length()? != object.len() {
        return Ok(());
    }
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    stand.reach_boot_count(ANSWERER, ANSWERER_BOOT_COUNT)?;
    stand.reach_boot_count(ASKER, ASKER_BOOT_COUNT)?;
    let offer = Offer {
        object: &object,
        object_length: CONTENT_LENGTH,
        name: Some("hello.txt"),
        media_type: Some("text/plain"),
    };
    // The exchanges before those of the examples.
    loop {
        let (_, exchange) = stand.offer(ASKER, ANSWERER, &offer)?;
        stand.stop_waiting(ASKER, exchange)?;
        if exchange.exchange_number + 1 >= FIRST_EXCHANGE {
            break;
        }
    }
    stand.settle()?;
    stand.plain_taken(ANSWERER)?;
    let begun = stand.begin_reading(ASKER, &object, CONTENT_LENGTH, Some(CONTENT_LENGTH))?;
    let mut reading = begun.map_err(|status| format!("cpb_object_reading_init returned {status:?}"))?;
    reading.take_stored(CONTENT.get(..STORED).unwrap_or_default())?;
    let stored = cpb_object_result::CPB_OBJECT_RESULT_STORED;
    let computes_this_hash = object_hash(CONTENT)? == object;
    for (row, section) in [("OE-001", "A.1"), ("OE-002", "A.2"), ("OE-003", "A.3"), ("OE-004", "A.4")] {
        let (status, exchange) = match row {
            "OE-001" => stand.offer(ASKER, ANSWERER, &offer)?,
            "OE-002" => stand.ask_range((ASKER, ANSWERER), &mut reading, ONE_PACKET)?,
            "OE-003" => stand.send_result(ASKER, ANSWERER, &object, stored)?,
            _ => {
                let begun = stand.begin_reading(ASKER, &object, CONTENT_LENGTH, None)?;
                reading = begun.map_err(|status| format!("cpb_object_reading_init returned {status:?}"))?;
                stand.ask_range((ASKER, ANSWERER), &mut reading, ONE_PACKET)?
            }
        };
        stand.settle()?;
        let taken: Vec<Vec<u8>> = stand.plain_taken(ANSWERER)?.iter().map(Taken::bytes).collect();
        let observed: Vec<String> = taken.iter().map(|bytes| hex(bytes)).collect();
        let name = section.to_lowercase();
        if row != "OE-004" {
            let request = example(&format!("{name}-request"))?;
            stand.check_object(
                &[row],
                section,
                &format!("the request is {}", hex(&request)),
                &format!("{status:?}: {}", observed.join("; ")),
                status == OK && taken == [request],
            )?;
        }
        let answer = example(&format!("{name}-{}", if row == "OE-004" { "error" } else { "response" }))?;
        stand.plain_bytes(ANSWERER, ASKER, OBJECT_TRANSFER, &answer)?;
        let events = stand.events(ASKER)?;
        let event = events.iter().find(|event| event.exchange == exchange).ok_or("an exchange without an outcome")?;
        let Detail::Ended(ended) = &event.detail else { return Err(Failure::from("no end of an exchange")) };
        let held = match row {
            "OE-001" => read_offer_answer(&ended.response).1.0 == u32::from(answer::NOTED),
            "OE-002" => {
                let (status, step) = reading.take(event)?;
                // In a cipher suite with another hash the same content is not this object.
                let whole = step.kind == StepKind::CPB_OBJECT_READING_WHOLE;
                status == OK && whole == computes_this_hash && (!whole || Some(&*step.data) == CONTENT.get(STORED..))
            }
            "OE-003" => ended.response.is_empty() && ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE,
            _ => {
                let (status, step) = reading.take(event)?;
                status == OK
                    && step.kind == StepKind::CPB_OBJECT_READING_REFUSED
                    && step.error_code == OBJECT_NOT_AVAILABLE
            }
        };
        stand.check_object(
            &[row],
            section,
            &format!("the answer {} is taken as the example says", hex(&answer)),
            &format!("{ended:?}"),
            held,
        )?;
    }
    stand.finish()
}

/// The application data of A.5 are written, read and hashed as it says.
///
/// Requirement: OE-005
/// Requirement: OS-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_data_of_the_example_have_its_hash() -> Result<(), Failure> {
    let test = test_name!("the_data_of_the_example_have_its_hash");
    let mut stand = Stand::plain_asker(test, SEED, with_objects())?;
    let found = data_vectors()?.into_iter().find(|(id, _, _)| id == "example-a.5");
    let (_, bytes, data) = found.ok_or("no vector example-a.5")?;
    let (salt, lamp, chat): (Vec<u8>, _, _) = ((0..32).collect(), "com.example.lamp", "org.example.chat");
    let written = ApplicationData::new(&salt, &[(lamp, &[2]), (chat, b"en")]);
    let (status, read) = read_application_data(&bytes)?;
    stand.approve_application_data(Some(&bytes))?;
    let received = cpb_application_protocols_sys::cpb_application_data_state::CPB_APPLICATION_DATA_RECEIVED;
    let held = stand.application_data_is(ANSWERER, Some(&bytes), &["OE-005", "OS-038"], received)?;
    stand.check_object(
        &["OE-005"],
        "A.5",
        "75 bytes with the entries of two applications",
        &format!("{status:?}: {read:?}"),
        written.write() == bytes
            && read.as_ref() == Some(&written)
            && (data.as_ref(), held.as_ref()) == (Some(&written), Some(&written)),
    )?;
    stand.finish()
}
