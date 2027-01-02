// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The vectors of `vectors/application-protocols/membership-request.json`: what the second reader and the library do
//! with each; and the examples of membership-request.md Appendix A, byte for byte, with the library on either side.

use cpb_application_protocols_sys::{cpb_code_state, cpb_exchange_outcome};
use cpb_application_protocols_tests::membership::{
    MEMBERSHIP_REQUEST, MembershipBody, code_kind, form, has_the_form_of_a_code, is_short_code, operation, read_state,
    state,
};
use cpb_application_protocols_tests::membership_calls::read_code_state;
use cpb_application_protocols_tests::membership_scenes::{CodeKind, HOST, REQUESTER, Scene, roomy_host};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, code, from_hex, hex};
use cpb_application_protocols_tests::object_calls::hash_length;
use cpb_application_protocols_tests::protocols::Ended;
use cpb_application_protocols_tests::scenes::{told, told_outcome};
use cpb_application_protocols_tests::stand::suite_of_the_run;
use cpb_application_protocols_tests::test_name;
use cpb_application_protocols_tests::vector_files::{list, number, text, vector_file};
use cpb_application_protocols_tests::wire::Taken;
use cpb_conformance::json::Value;
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::World;

/// The seed of every run in this file.
const SEED: u64 = 0x4D56_4543;
/// The boot counts of Appendix A, the exchange of its first code and that of `leave`.
const REQUESTER_BOOT_COUNT: u32 = 7;
const HOST_BOOT_COUNT: u32 = 3;
const CONVEYED: u32 = 60;
const LEFT: u32 = 64;
/// The short code of A.2.
const DIGITS: &str = "31415926";
/// The bytes of an `ExchangeId` in a message: after its kind.
const EXCHANGE_AT: std::ops::Range<usize> = 1..9;
/// The rows of every vector.
const ROWS: [&str; 11] =
    ["MP-002", "MS-001", "MS-003", "MS-004", "MS-007", "MS-014", "MS-019", "MS-020", "ML-029", "ML-030", "ML-032"];

/// What a receiver does with a message: the outcome by its name in the file, and the body it reads.
type Fate = (String, Option<Vec<u8>>);

/// One vector.
#[derive(Clone, Debug)]
struct Vector {
    id: String,
    section: String,
    suite: u32,
    /// The operation that a response or an error answers.
    answers: Option<String>,
    bytes: Vec<u8>,
    fate: Fate,
}

/// The bytes of the body of an accepted message from its fields in the file.
fn body_of(value: &Value) -> Result<Vec<u8>, Failure> {
    let Some(body) = value.get("body") else { return Ok(Vec::new()) };
    if body.get("state").is_some() {
        const STATES: [&str; 8] =
            ["open", "awaiting_decision", "admitted", "refused", "expired", "checks_failed", "revoked", "unknown"];
        let name = text(body, "state")?;
        let found = (state::OPEN..).zip(STATES).find(|(_, known)| *known == name);
        return found.map(|(value, _)| vec![value]).ok_or_else(|| Failure::from(format!("no state is called {name}")));
    }
    if body.get("operation").is_none() {
        return Ok(if body.get("code").is_some() { from_hex(&text(body, "code")?)? } else { Vec::new() });
    }
    let asked = match text(body, "operation")?.as_str() {
        "convey_code" if body.get("digits").is_some() => MembershipBody::short_code(&text(body, "digits")?),
        "convey_code" => MembershipBody::device_code(&from_hex(&text(body, "code")?)?),
        "issue_code" => MembershipBody::Issue,
        "code_state" => {
            let code = body.get("code").ok_or("a question without a code")?;
            MembershipBody::State(ExchangeId::new(number(code, "boot_count")?, number(code, "exchange_number")?))
        }
        _ => MembershipBody::Leave,
    };
    Ok(asked.write())
}

/// Every vector.
fn vectors() -> Result<Vec<Vector>, Failure> {
    let file = vector_file("membership-request.json")?;
    let read = list(&file, "messages")?.iter().map(|vector| {
        Ok(Vector {
            id: text(vector, "id")?,
            section: text(vector, "section")?,
            suite: number(vector, "cipher_suite")?,
            answers: vector.get("answers").map(|_| text(vector, "answers")).transpose()?,
            bytes: from_hex(&text(vector, "bytes")?)?,
            fate: (text(vector, "outcome")?, vector.get("value").map(body_of).transpose()?),
        })
    });
    read.collect()
}

/// The digits of a short code in a cipher suite, if it has them, and the bytes after the header of a code of a new device and
/// of one of the host (membership-request.md 6.1, 6.2).
fn lengths_of(suite: u32) -> Result<(Option<usize>, usize, usize), Failure> {
    Ok(match suite {
        0x0001 => (Some(8), 64, 165),
        0x0002 => (Some(8), 64, 148),
        0x0003 => (Some(8), 64, 2692),
        0x0004 => (Some(8), 80, 2724),
        0x0005 => (Some(11), 64, 228),
        0x0006 => (None, 64, 165),
        _ => return Err(Failure::from(format!("no cipher suite {suite:#06x}"))),
    })
}

/// What the second reader does with the bytes of a vector.
fn read_again(vector: &Vector) -> Result<Fate, Failure> {
    let (digits, device_code, host_code) = lengths_of(vector.suite)?;
    let refused = |outcome: &str| (outcome.to_owned(), None);
    let accepted = |body: Vec<u8>| ("accept".to_owned(), Some(body));
    Ok(match (Message::read(&vector.bytes), vector.answers.as_deref()) {
        (Ok(Message::Request(request)), _) => match MembershipBody::read(&request.body, digits) {
            Ok(MembershipBody::Convey { form: form::DEVICE_CODE, code })
                if !has_the_form_of_a_code(&code, code_kind::OF_A_NEW_DEVICE, device_code) =>
            {
                refused("malformed_request")
            }
            Ok(MembershipBody::Convey { form: form::SHORT_CODE, code })
                if !std::str::from_utf8(&code).is_ok_and(is_short_code) =>
            {
                refused("malformed_request")
            }
            Ok(asked) => accepted(asked.write()),
            Err(code::NOT_SUPPORTED) => refused("not_supported"),
            Err(_) => refused("malformed_request"),
        },
        (Ok(Message::Error { .. }), _) => accepted(Vec::new()),
        (Ok(Message::Response { body, .. }), Some("issue_code"))
            if has_the_form_of_a_code(&body, code_kind::OF_THE_HOST, host_code) =>
        {
            accepted(body)
        }
        (Ok(Message::Response { body, .. }), Some("code_state")) => match body.first() {
            Some(value) => accepted(vec![read_state(*value)]),
            None => refused("response_not_understood"),
        },
        (Ok(Message::Response { body, .. }), Some("convey_code" | "leave")) if body.is_empty() => accepted(body),
        (Ok(Message::Response { .. }), _) => refused("response_not_understood"),
        _ => refused("discard"),
    })
}

/// The second reader of the tests does with every vector what the file says.
///
/// Requirement: MP-002
/// Requirement: MS-001
/// Requirement: MS-003
/// Requirement: MS-004
/// Requirement: MS-007
/// Requirement: MS-014
/// Requirement: MS-019
/// Requirement: MS-020
/// Requirement: ML-029
/// Requirement: ML-030
/// Requirement: ML-032
#[test]
fn the_second_reader_agrees_with_every_vector() -> Result<(), Failure> {
    let test = test_name!("the_second_reader_agrees_with_every_vector");
    let world = World::new(SEED);
    for vector in vectors()? {
        let (section, read) = (format!("membership-request.md {}", vector.section), read_again(&vector)?);
        let (expected, strength) = (format!("{}: {:02x?}", vector.id, vector.fate), Strength::Required);
        let claim = Claim { test, requirements: &ROWS, section: &section, expected: &expected, strength };
        check(&world, claim, &format!("{read:02x?}"), read == vector.fate)?;
    }
    Ok(())
}

/// The bytes of a vector in this exchange, so that no two vectors are copies of one request.
fn in_the_exchange(vector: &Vector, exchange: ExchangeId) -> Vec<u8> {
    let mut bytes = vector.bytes.clone();
    if let Some(place) = bytes.get_mut(EXCHANGE_AT) {
        place.copy_from_slice(&exchange.write());
    }
    bytes
}

/// Checks what a host with the library does with a request or a notification.
fn is_taken_by_the_host(scene: &mut Scene, number: u32, vector: &Vector) -> Result<(), Failure> {
    let exchange = ExchangeId::new(REQUESTER_BOOT_COUNT, number);
    scene.stand.plain_bytes(REQUESTER, HOST, MEMBERSHIP_REQUEST, &in_the_exchange(vector, exchange))?;
    let answers = scene.stand.plain_messages(REQUESTER)?;
    let response = match answers.as_slice() {
        [Message::Response { exchange: answered, body }] if *answered == exchange => Some(body.as_slice()),
        _ => None,
    };
    let asked = vector.fate.1.as_ref().and_then(|body| body.first().copied());
    let held = match (vector.fate.0.as_str(), asked) {
        ("accept", Some(operation::CONVEY_CODE | operation::LEAVE)) => response == Some(&[]),
        ("accept", Some(operation::ISSUE_CODE)) => response.is_some_and(|code| !code.is_empty()),
        ("accept", Some(operation::CODE_STATE)) => response == Some(&[state::UNKNOWN]),
        ("discard", _) => answers.is_empty(),
        ("not_supported", _) => answers == [Message::error(exchange, code::NOT_SUPPORTED)],
        ("malformed_request", _) => answers == [Message::error(exchange, code::MALFORMED_REQUEST)],
        _ => false,
    };
    scene.stand.check_membership(
        &ROWS,
        &vector.section,
        &format!("{}, {}: {}", vector.id, hex(&vector.bytes), vector.fate.0),
        &told(&answers),
        held,
    )
}

/// Whether an exchange of the library ended as the vector says.
fn has_the_outcome(vector: &Vector, ended: &Ended) -> bool {
    type Outcome = cpb_exchange_outcome;
    match (&vector.fate, Message::read(&vector.bytes)) {
        ((_, Some(_)), Ok(Message::Error { code, .. })) => {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == code
        }
        ((_, Some(body)), Ok(_)) => {
            let read = if vector.answers.as_deref() == Some("code_state") {
                let expected = body.first().map(|value| cpb_code_state(u32::from(*value)));
                expected == Some(read_code_state(&ended.response).1)
            } else {
                ended.response == *body
            };
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && read
        }
        _ => {
            vector.fate.0 == "response_not_understood" && ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD
        }
    }
}

/// The library does with every vector of its cipher suite what the file says, as the host or as the requester.
///
/// Requirement: MP-001
/// Requirement: MP-002
/// Requirement: MS-001
/// Requirement: MS-003
/// Requirement: MS-004
/// Requirement: MS-007
/// Requirement: MS-014
/// Requirement: MS-019
/// Requirement: MS-020
/// Requirement: ML-029
/// Requirement: ML-030
/// Requirement: ML-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_does_what_every_vector_says() -> Result<(), Failure> {
    let test = test_name!("the_library_does_what_every_vector_says");
    let suite = suite_of_the_run()?.0;
    let mut taking = Scene::plain(test, SEED, roomy_host())?;
    taking.stand.reach_boot_count(HOST, HOST_BOOT_COUNT)?;
    taking.stand.reach_boot_count(REQUESTER, REQUESTER_BOOT_COUNT)?;
    let mut asking = Scene::asking(test, SEED)?;
    let (_, shown) = asking.device_with_code(CodeKind::Device)?;
    for (number, vector) in (1..).zip(vectors()?.into_iter().filter(|vector| vector.suite == suite)) {
        let asked = match vector.answers.as_deref() {
            None => {
                is_taken_by_the_host(&mut taking, number, &vector)?;
                continue;
            }
            Some("convey_code") => shown.conveyed(),
            Some("issue_code") => MembershipBody::Issue,
            Some("code_state") => MembershipBody::State(ExchangeId::new(REQUESTER_BOOT_COUNT, CONVEYED)),
            Some(_) => MembershipBody::Leave,
        };
        let exchange = asking.has_called(&asked)?;
        asking.stand.settle()?;
        asking.stand.plain_messages(HOST)?;
        asking.stand.plain_bytes(HOST, REQUESTER, MEMBERSHIP_REQUEST, &in_the_exchange(&vector, exchange))?;
        let ended = asking.stand.outcome(REQUESTER, exchange)?;
        asking.stand.check_membership(
            &ROWS,
            &vector.section,
            &format!("{}, {}: {}", vector.id, hex(&vector.bytes), vector.fate.0),
            &told_outcome(ended.as_ref()),
            ended.as_ref().is_some_and(|ended| has_the_outcome(&vector, ended)),
        )?;
    }
    taking.stand.finish()?;
    asking.stand.finish()
}

/// The bytes of an example.
fn example(name: &str) -> Result<Vec<u8>, Failure> {
    let id = format!("example-{name}");
    let found = vectors()?.into_iter().find(|vector| vector.id == id);
    found.map(|vector| vector.bytes).ok_or_else(|| Failure::from(format!("no vector {id}")))
}

/// Whether the codes of the cipher suite of the run are as long as those of the examples.
fn has_the_lengths_of_the_examples() -> Result<bool, Failure> {
    Ok(lengths_of(suite_of_the_run()?.0)?.0 == Some(DIGITS.len()) && hash_length()? == 32)
}

/// What a party was sent since the last look, as bytes.
fn messages_to(scene: &mut Scene, party: usize) -> Result<Vec<Vec<u8>>, Failure> {
    Ok(scene.stand.plain_taken(party)?.iter().map(Taken::bytes).collect())
}

/// Checks that one message came, with the bytes of the example.
fn is_the_example(scene: &Scene, (row, section): (&str, &str), came: &[Vec<u8>], name: &str) -> Result<(), Failure> {
    let expected = example(name)?;
    let observed: Vec<String> = came.iter().map(|bytes| hex(bytes)).collect();
    let text = format!("{name} is {}", hex(&expected));
    scene.stand.check_membership(&[row], section, &text, &observed.join("; "), came == [expected])
}

/// The library answers the requests of Appendix A with the bytes that stand there. The code of A.1 is of no device that could
/// use it, so the exchange before A.2 conveys one that is.
///
/// Requirement: ME-001
/// Requirement: ME-002
/// Requirement: ME-003
/// Requirement: ME-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_answers_as_the_examples_say() -> Result<(), Failure> {
    let test = test_name!("the_host_answers_as_the_examples_say");
    if !has_the_lengths_of_the_examples()? {
        return Ok(());
    }
    for with_a_device in [false, true] {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        scene.stand.reach_boot_count(HOST, HOST_BOOT_COUNT)?;
        scene.stand.reach_boot_count(REQUESTER, REQUESTER_BOOT_COUNT)?;
        let (device, shown) = scene.device_with_code(CodeKind::Device)?;
        let mut first = example("a.1-request")?;
        if with_a_device {
            let code = shown.conveyed().write();
            first.splice(first.len().saturating_sub(code.len()).., code);
        }
        scene.stand.plain_bytes(REQUESTER, HOST, MEMBERSHIP_REQUEST, &first)?;
        let came = messages_to(&mut scene, REQUESTER)?;
        is_the_example(&scene, ("ME-001", "A.1"), &came, "a.1-response")?;
        if with_a_device {
            scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
            for (place, asked, answered) in [
                (("ME-002", "A.2"), "a.2-request", "a.2-error"),
                (("ME-003", "A.3"), "a.3-request", "a.3-response"),
                (("ME-004", "A.4"), "a.4-request", "a.4-response"),
            ] {
                scene.stand.plain_bytes(REQUESTER, HOST, MEMBERSHIP_REQUEST, &example(asked)?)?;
                let came = messages_to(&mut scene, REQUESTER)?;
                is_the_example(&scene, place, &came, answered)?;
            }
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// The library sends the requests of Appendix A with the bytes that stand there and takes the answers as written.
///
/// Requirement: ME-001
/// Requirement: ME-002
/// Requirement: ME-003
/// Requirement: ME-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_requester_asks_as_the_examples_say() -> Result<(), Failure> {
    type Outcome = cpb_exchange_outcome;
    let test = test_name!("the_requester_asks_as_the_examples_say");
    if !has_the_lengths_of_the_examples()? {
        return Ok(());
    }
    let mut scene = Scene::asking(test, SEED)?;
    scene.stand.reach_boot_count(HOST, HOST_BOOT_COUNT)?;
    scene.stand.reach_boot_count(REQUESTER, REQUESTER_BOOT_COUNT)?;
    let Message::Request(first) = Message::read(&example("a.1-request")?)? else {
        return Err(Failure::from("the first example is a request"));
    };
    let MembershipBody::Convey { code: conveyed, .. } =
        MembershipBody::read(&first.body, None).map_err(|error| format!("an example that gets {error:#06x}"))?
    else {
        return Err(Failure::from("the first example conveys a code"));
    };
    let steps = [
        (("ME-001", "A.1"), MembershipBody::device_code(&conveyed), "a.1", "response"),
        (("ME-002", "A.2"), MembershipBody::short_code(DIGITS), "a.2", "error"),
        (("ME-003", "A.3"), MembershipBody::State(first.exchange), "a.3", "response"),
        (("ME-004", "A.4"), MembershipBody::Leave, "a.4", "response"),
    ];
    for (place, body, name, answered) in steps {
        let request = format!("{name}-request");
        let wanted = Message::read(&example(&request)?)?.exchange();
        // The exchanges between those of the examples.
        let exchange = loop {
            let before = scene.stand.state(REQUESTER)?;
            let exchange = scene.has_called(&body)?;
            scene.stand.settle()?;
            if exchange == wanted {
                break exchange;
            }
            scene.stand.stop_waiting(REQUESTER, exchange)?;
            scene.stand.settle()?;
            messages_to(&mut scene, HOST)?;
            if exchange.exchange_number >= LEFT || before.boot_count != REQUESTER_BOOT_COUNT {
                return Err(Failure::from(format!("the exchange {exchange} is past {wanted}")));
            }
        };
        let came = messages_to(&mut scene, HOST)?;
        is_the_example(&scene, place, &came, &request)?;
        let answer = example(&format!("{name}-{answered}"))?;
        scene.stand.plain_bytes(HOST, REQUESTER, MEMBERSHIP_REQUEST, &answer)?;
        let ended = scene.stand.outcome(REQUESTER, exchange)?;
        let held = ended.as_ref().is_some_and(|ended| match name {
            "a.2" => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == code::BUSY,
            "a.3" => read_code_state(&ended.response).1.0 == u32::from(state::AWAITING_DECISION),
            _ => ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && ended.response.is_empty(),
        });
        let expected = format!("the answer {} is taken as the example says", hex(&answer));
        scene.stand.check_membership(&[place.0], place.1, &expected, &told_outcome(ended.as_ref()), held)?;
    }
    scene.stand.finish()
}
