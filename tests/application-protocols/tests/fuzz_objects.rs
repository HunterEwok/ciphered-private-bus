// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changed bodies of Object Transfer (object-transfer.md) for a device with the library, from a device of another
//! maker, and changed application data, each judged by the second reader.
//!
//! `CPB_FUZZ_INPUTS` sets the number of inputs of each fuzzer and `CPB_FUZZ_SEED` which they are; a finding
//! begins with the two that repeat it.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_object_offer_answer, cpb_object_result};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, hex};
use cpb_application_protocols_tests::object_calls::{
    Offer, Reading, Step, hash_length, object_hash, read_application_data, read_offer_answer,
};
use cpb_application_protocols_tests::object_scenes::{
    CHAT_APPLICATION, LAMP_APPLICATION, Shelf, StepKind, content_of, salt_of, says_what_is_asked, told_steps,
    with_objects,
};
use cpb_application_protocols_tests::objects::{
    ApplicationData, Asked, OBJECT_TRANSFER, answer, ending, fits_the_range, range_body, read_range_body,
};
use cpb_application_protocols_tests::protocols::{Detail, Ended};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, changed, code_of, one_of, told, told_outcome};
use cpb_application_protocols_tests::stand::{OK, Stand};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::fuzz::{Watchdog, inputs, progress, run_seed, to_repeat};
use cpb_simulator::Random;

/// The seed the seeds of the runs come from, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x464F_424A;
/// The inputs one group takes, so that the history a run reads stays short.
const INPUTS_PER_GROUP: u64 = 40;
/// The object of every exchange here, and the most bytes the recipient takes of one.
const LENGTH: u64 = 30;
const GREATEST: u64 = 50;
/// What the recipient has stored of it in half of the readings, and how much it asks for.
const STORED: usize = 10;
const ASKED: u32 = 20;

type Outcome = cpb_exchange_outcome;

/// Whether the texts of an offer are what its structure says: a name in UTF-8 and a type in ASCII.
fn has_texts(asked: &Asked) -> bool {
    match asked {
        Asked::Offer { name, media_type, .. } => std::str::from_utf8(name).is_ok() && media_type.is_ascii(),
        _ => true,
    }
}

/// A source and a recipient given a changed body answer it as the second reader reads it, and give the application only
/// what follows the document.
///
/// Requirement: OP-002
/// Requirement: OS-002
/// Requirement: OL-010
/// Requirement: OL-032
/// Requirement: OL-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_requests_for_objects() -> Result<(), Failure> {
    let test = test_name!("fuzz_requests_for_objects");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let (total, length) = (inputs(), hash_length()?);
    let content = content_of(usize::try_from(LENGTH).unwrap_or_default());
    let (shelf, object) = (Shelf::of(&[&content])?, object_hash(&content)?);
    let (name, media_type) = (b"hello.txt".to_vec(), b"text/plain".to_vec());
    let seeds = [
        Asked::Offer { object: object.clone(), object_length: LENGTH, name, media_type }.write(),
        Asked::read_of(&object, 3, ASKED).write(),
        Asked::read_of(&object, LENGTH, 1).write(),
        Asked::Ended { object, result: ending::STORED }.write(),
    ];
    let mut given = 0;
    while given < total {
        let mut stand = Stand::plain_asker(test, random.next_u64(), with_objects())?;
        for (number, input) in (1..).zip(given..total.min(given + INPUTS_PER_GROUP)) {
            let mut body = changed(&mut random, &seeds);
            body.truncate(1000);
            let label = format!("{}: input {input}, {}", to_repeat(seed, input), hex(&body));
            let read = Asked::read(&body, length);
            let request = stand.plain_request(ASKER, ANSWERER, number, 1, &body)?;
            let (answers, events) = watchdog.watch(watchdog.too_long(test, "3", stand.world.seed, &label), || {
                let answers = stand.asks(OBJECT_TRANSFER, &request)?;
                Ok::<_, Failure>((answers, stand.requests(ANSWERER)?))
            })?;
            let refused = events.is_empty() && answers.len() == 1;
            let held = match &read {
                Err(code) => refused && code_of(&answers) == Some(*code),
                Ok(asked) if refused => !has_texts(asked),
                Ok(asked) => {
                    let [event] = events.as_slice() else {
                        return Err(Failure::from(format!(
                            "{label}, read as {read:?}: {events:?}; {}",
                            told(&answers)
                        )));
                    };
                    let (_, given) = stand.asked_object(ANSWERER, event)?;
                    answers.is_empty() && says_what_is_asked(&given, asked)
                }
            };
            stand.check_object(
                &["OP-002", "OS-002", "OL-010", "OL-032", "OL-033"],
                "3, 4",
                "the device gives what the second reader reads, or answers the error it names",
                &format!("{label}, read as {read:?}: {events:?}; {}", told(&answers)),
                held,
            )?;
            // The offers, reads and results are answered, so that the next ones have a place.
            for event in events {
                let (request, asked) = stand.asked_object(ANSWERER, &event)?;
                let bytes = shelf.given(&asked.object).unwrap_or_default();
                let begin = usize::try_from(asked.offset).unwrap_or(usize::MAX);
                match read {
                    Ok(Asked::Offer { .. }) => {
                        stand.answer_offer(ANSWERER, request, cpb_object_offer_answer::CPB_OBJECT_OFFER_NOTED)?;
                    }
                    Ok(Asked::Read { .. }) => {
                        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                        stand.send_range(ANSWERER, request, length, bytes.get(begin..).unwrap_or_default())?;
                    }
                    _ => {
                        stand.take_result(ANSWERER, request)?;
                    }
                }
            }
            stand.settle()?;
            stand.plain_messages(ASKER)?;
        }
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        stand.finish()?;
    }
    Ok(())
}

/// What the library asked before a changed response comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Question {
    Offer,
    Result,
    Range { known: bool, stored: bool },
}

impl Question {
    const ALL: [Self; 6] = [
        Self::Offer,
        Self::Result,
        Self::Range { known: false, stored: false },
        Self::Range { known: false, stored: true },
        Self::Range { known: true, stored: false },
        Self::Range { known: true, stored: true },
    ];
}

/// The kinds of step that the text allows after the response `body` to a range.
fn steps_after(content: &[u8], known: bool, offset: usize, body: &[u8]) -> Vec<StepKind> {
    let Ok((length, data)) = read_range_body(body) else {
        return vec![StepKind::CPB_OBJECT_READING_NOT_UNDERSTOOD];
    };
    let begin = u64::try_from(offset).unwrap_or(u64::MAX);
    if length < begin {
        // The bytes cannot lie in such an object, and the recipient has had more of it already.
        return vec![StepKind::CPB_OBJECT_READING_NOT_UNDERSTOOD, StepKind::CPB_OBJECT_READING_MISMATCH];
    }
    if !fits_the_range(begin, ASKED, length, data.len()) {
        return vec![StepKind::CPB_OBJECT_READING_NOT_UNDERSTOOD];
    }
    if known && length != LENGTH {
        return vec![StepKind::CPB_OBJECT_READING_MISMATCH];
    }
    if length > GREATEST {
        return vec![StepKind::CPB_OBJECT_READING_TOO_LONG];
    }
    let end = offset + data.len();
    if u64::try_from(end) != Ok(length) {
        return vec![StepKind::CPB_OBJECT_READING_PART];
    }
    let whole = end == content.len() && content.get(offset..) == Some(data.as_slice());
    vec![if whole { StepKind::CPB_OBJECT_READING_WHOLE } else { StepKind::CPB_OBJECT_READING_MISMATCH }]
}

/// Whether the answer to an offer or a result has the outcome that the document gives it.
fn has_its_outcome(question: Question, body: &[u8], ended: &Ended) -> bool {
    let understood = match question {
        Question::Offer => !body.is_empty(),
        _ => body.is_empty(),
    };
    let outcome =
        if understood { Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE } else { Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD };
    let answered = match body.first() {
        Some(&value) if question == Question::Offer => {
            let assigned = (answer::NOTED..=answer::TOO_LONG).contains(&value);
            read_offer_answer(&ended.response).1.0 == u32::from(if assigned { value } else { answer::NOTED })
        }
        _ => true,
    };
    ended.outcome == outcome && answered
}

/// Asks with the library: the exchange, and the reading that asked for a range.
fn ask(stand: &mut Stand, question: Question, content: &[u8]) -> Result<(ExchangeId, Option<Reading>), Failure> {
    let object = object_hash(content)?;
    let (status, exchange, reading) = match question {
        Question::Offer => {
            let offer = Offer { object: &object, object_length: LENGTH, name: None, media_type: None };
            let (status, exchange) = stand.offer(ASKER, ANSWERER, &offer)?;
            (status, exchange, None)
        }
        Question::Result => {
            let result = cpb_object_result::CPB_OBJECT_RESULT_STORED;
            let (status, exchange) = stand.send_result(ASKER, ANSWERER, &object, result)?;
            (status, exchange, None)
        }
        Question::Range { known, stored } => {
            let reading = stand.begin_reading(ASKER, &object, GREATEST, known.then_some(LENGTH))?;
            let mut reading = reading.map_err(|status| format!("cpb_object_reading_init returned {status:?}"))?;
            if stored {
                reading.take_stored(content.get(..STORED).unwrap_or_default())?;
            }
            let (status, exchange) = stand.ask_range((ASKER, ANSWERER), &mut reading, ASKED)?;
            (status, exchange, Some(reading))
        }
    };
    stand.sent("a call that asks", status)?;
    Ok((exchange, reading))
}

/// A recipient and a source given a changed response have what the second reader says of its bytes, and no byte of an
/// object that is not whole is given as the object.
///
/// Requirement: OP-002
/// Requirement: OP-016
/// Requirement: OP-017
/// Requirement: OS-005
/// Requirement: OS-014
/// Requirement: OS-035
/// Requirement: OS-036
/// Requirement: OL-033
/// Requirement: OL-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_responses_about_objects() -> Result<(), Failure> {
    let test = test_name!("fuzz_responses_about_objects");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let content = content_of(usize::try_from(LENGTH).unwrap_or_default());
    let mut given = 0;
    while given < total {
        let mut stand = Stand::plain_answerer(test, random.next_u64(), with_objects())?;
        for input in given..total.min(given + INPUTS_PER_GROUP) {
            let question = one_of(&mut random, &Question::ALL).copied().unwrap_or(Question::Offer);
            let (exchange, reading) = ask(&mut stand, question, &content)?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            let offset = if matches!(question, Question::Range { stored: true, .. }) { STORED } else { 0 };
            let seeds = match question {
                Question::Offer => vec![vec![answer::NOTED], vec![answer::TOO_LONG, 0]],
                Question::Result => vec![Vec::new()],
                Question::Range { .. } => {
                    let data = content.get(offset..).unwrap_or_default();
                    let data = data.get(..usize::try_from(ASKED).unwrap_or_default()).unwrap_or(data);
                    vec![range_body(LENGTH, data), range_body(LENGTH, data.get(..5).unwrap_or_default())]
                }
            };
            let mut body = changed(&mut random, &seeds);
            body.truncate(1000);
            let label = format!("{}: input {input}, {question:?}, {}", to_repeat(seed, input), hex(&body));
            let events = watchdog.watch(watchdog.too_long(test, "3, 5", stand.world.seed, &label), || {
                stand.answers_plainly(OBJECT_TRANSFER, &Message::response(exchange, &body))?;
                stand.events(ASKER)
            })?;
            let [event] = events.as_slice() else {
                return Err(Failure::from(format!("{label}: one outcome expected, not {events:?}")));
            };
            let Detail::Ended(ended) = &event.detail else {
                return Err(Failure::from(format!("{label}: {event:?} is no end of an exchange")));
            };
            let (held, steps): (bool, Vec<Step>) = match reading {
                None => (has_its_outcome(question, &body, ended), Vec::new()),
                Some(mut reading) => {
                    let (status, step) = reading.take(event)?;
                    let known = matches!(question, Question::Range { known: true, .. });
                    let with_data =
                        matches!(step.kind, StepKind::CPB_OBJECT_READING_PART | StepKind::CPB_OBJECT_READING_WHOLE);
                    let data = if with_data { read_range_body(&body).map(|(_, data)| data)? } else { Vec::new() };
                    let fits = steps_after(&content, known, offset, &body).contains(&step.kind) && step.data == data;
                    (status == OK && fits, vec![step])
                }
            };
            stand.check_object(
                &["OP-002", "OP-016", "OP-017", "OS-005", "OS-014", "OS-035", "OS-036", "OL-033", "OL-034"],
                "3, 5.3",
                "the outcome is what the second reader says of the response",
                &format!("{label}: {}; {}", told_outcome(Some(ended)), told_steps(&steps)),
                held,
            )?;
        }
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        stand.finish()?;
    }
    Ok(())
}

/// Whether every name has the characters of Section 6.1 alone.
fn has_names(data: &ApplicationData) -> bool {
    let fits = |byte: &u8| byte.is_ascii_alphanumeric() || b"-.".contains(byte);
    data.entries.iter().all(|(name, _)| name.iter().all(fits))
}

/// Changed application data are read as the second reader reads them, or are malformed for both.
///
/// Requirement: OS-041
/// Requirement: OS-042
/// Requirement: OL-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_application_data() -> Result<(), Failure> {
    let test = test_name!("fuzz_application_data");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let stand = Stand::plain_asker(test, SEED, with_objects())?;
    let long = content_of(300);
    let seeds = [
        ApplicationData::new(&salt_of(0), &[]),
        ApplicationData::new(&salt_of(0), &[(LAMP_APPLICATION, &[2]), (CHAT_APPLICATION, b"en")]),
        ApplicationData::new(&salt_of(1), &[("com.example", b""), (LAMP_APPLICATION, &long), ("z.z", b"z")]),
    ]
    .map(|data| data.write());
    for input in 0..total {
        let bytes = changed(&mut random, &seeds);
        let label = format!("{}: input {input}, {}", to_repeat(seed, input), hex(&bytes));
        let (status, data) = watchdog
            .watch(watchdog.too_long(test, "6.1", stand.world.seed, &label), || read_application_data(&bytes))?;
        let read = ApplicationData::read(&bytes);
        let held = match (&read, &data) {
            (Ok(read), Some(data)) => read == data,
            (Ok(read), None) => !has_names(read),
            (Err(_), data) => data.is_none() && status != OK,
        };
        stand.check_object(
            &["OS-041", "OS-042", "OL-036"],
            "6.1",
            "the library reads what the second reader reads",
            &format!("{label}: {status:?}, {data:?}; the second reader: {read:?}"),
            held,
        )?;
        progress(test, input + 1, total);
    }
    stand.finish()
}
