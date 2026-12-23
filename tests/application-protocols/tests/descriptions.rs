// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Device Description (application-protocols.md 5): what a device lists, and which descriptions it takes.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_notifications_taken, cpb_protocols_status};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, Description, ECHO, Entry, ExchangeId, MAX_ASKED_PROTOCOLS, MAX_DESCRIPTION_TEXT_LENGTH,
    MAX_PAYLOAD_LENGTH, Message, PRIVATE_USE_FIRST, TRANSFER_RECEIPT, code, description_request, hex, short_string,
};
use cpb_application_protocols_tests::protocols::{Definition, DescriptionSetup, Detail, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, THIRD, ended_with, told, told_outcome};
use cpb_application_protocols_tests::stand::{
    FILES, FILES_NAME, LAMP, LAMP_NAME, LONGEST_FILE, LONGEST_NOTIFICATION, LONGEST_REQUEST, LONGEST_RESPONSE, OK,
    SENSOR, SENSOR_NAME, Stand, everything, lamp,
};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x4445_5343;
/// A number that no device of the tests defines.
const UNDEFINED: u16 = 0xF0FF;

type Outcome = cpb_exchange_outcome;

/// What a device with `everything` lists for a device it takes every protocol from.
fn every_entry() -> Vec<Entry> {
    let longest = LONGEST_REQUEST.max(LONGEST_NOTIFICATION);
    vec![
        Entry::new(ECHO, 1, ""),
        Entry::new(DEVICE_DESCRIPTION, LONGEST_NOTIFICATION, ""),
        Entry::new(TRANSFER_RECEIPT, 1, ""),
        Entry::new(LAMP, longest, LAMP_NAME),
        Entry::new(SENSOR, longest, SENSOR_NAME),
        Entry::new(FILES, LONGEST_FILE, FILES_NAME),
    ]
}

/// The entries of the numbers in `asked`, or all for none.
fn entries_of(asked: &[u16]) -> Vec<Entry> {
    every_entry().into_iter().filter(|entry| asked.is_empty() || asked.contains(&entry.number)).collect()
}

/// The library is asked by a device of another maker: its answers.
fn describes(
    stand: &mut Stand,
    asker: usize,
    exchange_number: u32,
    max_response_length: u32,
    body: &[u8],
) -> Result<Vec<Message>, Failure> {
    let request = stand.plain_request(asker, ANSWERER, exchange_number, max_response_length, body)?;
    stand.plain_message(asker, ANSWERER, DEVICE_DESCRIPTION, &Message::Request(request))?;
    stand.plain_messages(asker)
}

/// The description in the one answer.
fn description_in(answers: &[Message]) -> Option<Description> {
    match answers {
        [Message::Response { body, .. }] => Description::read(body).ok(),
        _ => None,
    }
}

/// The device lists what it is asked about: everything for an empty list, each number once in whatever
/// order it is asked, and nothing for a number it does not take.
///
/// Requirement: S-027
/// Requirement: S-028
/// Requirement: S-031
/// Requirement: P-037
/// Requirement: P-002
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_lists_what_is_asked_about() -> Result<(), Failure> {
    let test = test_name!("a_description_lists_what_is_asked_about");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let many: Vec<u16> = (0..=u16::MAX).rev().take(MAX_ASKED_PROTOCOLS - 1).chain([ECHO]).collect();
    let questions: [&[u16]; 8] = [
        &[],
        &[LAMP],
        &[FILES, ECHO, LAMP],
        &[LAMP, LAMP, ECHO, LAMP],
        &[UNDEFINED],
        &[0, UNDEFINED, SENSOR],
        &[TRANSFER_RECEIPT; MAX_ASKED_PROTOCOLS],
        &many,
    ];
    let boot_count = stand_boot(&mut stand)?;
    for (number, asked) in (1..).zip(questions) {
        let answers = describes(&mut stand, ASKER, number, 1, &description_request(asked))?;
        let expected = Description {
            manufacturer: b"Example".to_vec(),
            model: b"Lamp 2".to_vec(),
            software_version: Vec::new(),
            entries: entries_of(asked),
        };
        stand.check(
            &["S-027", "S-028", "S-031", "P-037", "P-002"],
            "5.1, 5.2",
            &format!("the description has the entries asked about by {} numbers", asked.len()),
            &told(&answers),
            answers == [Message::response(ExchangeId::new(boot_count, number), &expected.write())],
        )?;
    }
    stand.finish()
}

/// The boot count of the asker.
fn stand_boot(stand: &mut Stand) -> Result<u32, Failure> {
    Ok(stand.state(ASKER)?.boot_count)
}

/// A device lists only what it takes from the device it answers.
///
/// Requirement: S-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_depends_on_who_asks() -> Result<(), Failure> {
    let test = test_name!("a_description_depends_on_who_asks");
    let mut stand = Stand::new(test, SEED, vec![None, Some(everything()), None])?;
    for protocol in [LAMP, FILES] {
        let status = stand.set_taken_from(ANSWERER, protocol, ASKER, false)?;
        stand.sent("cpb_protocols_set_taken_from", status)?;
    }
    let without: Vec<Entry> =
        every_entry().into_iter().filter(|entry| ![LAMP, FILES].contains(&entry.number)).collect();
    for (asker, expected) in [(ASKER, without.clone()), (THIRD, every_entry())] {
        let answers = describes(&mut stand, asker, 1, 1, &description_request(&[]))?;
        let entries = description_in(&answers).map(|description| description.entries);
        stand.check(
            &["S-031"],
            "5.2",
            &format!("member {asker} sees {} protocols", expected.len()),
            &format!("{entries:?}"),
            entries == Some(expected),
        )?;
    }
    let answers = describes(&mut stand, ASKER, 2, 1, &description_request(&[LAMP]))?;
    let entries = description_in(&answers).map(|description| description.entries);
    stand.check(
        &["S-031"],
        "5.2",
        "asked about a protocol it does not take from the asker, the device has no entry for it",
        &format!("{entries:?}"),
        entries == Some(Vec::new()),
    )?;
    let status = stand.set_taken_from(ANSWERER, LAMP, ASKER, true)?;
    stand.sent("cpb_protocols_set_taken_from", status)?;
    let answers = describes(&mut stand, ASKER, 3, 1, &description_request(&[LAMP]))?;
    let entries = description_in(&answers).map(|description| description.entries);
    stand.check(
        &["S-031"],
        "5.2",
        "taken again, it is listed again",
        &format!("{entries:?}"),
        entries == Some(entries_of(&[LAMP])),
    )?;
    stand.finish()
}

/// A device with long texts and names, whose description takes more than one data packet.
fn wordy() -> Setup {
    let text = "m".repeat(MAX_DESCRIPTION_TEXT_LENGTH);
    let text: &'static str = Box::leak(text.into_boxed_str());
    let mut setup = everything();
    setup.texts = [Some(text); 3];
    for (number, definition) in (0..).zip(&mut setup.definitions) {
        let name = format!("com.example.{number}{}", "n".repeat(242));
        definition.private_name = Some(Box::leak(name.into_boxed_str()));
    }
    setup
}

/// A description too long for the requester gets `response_too_long`; about one protocol it fits in one data
/// packet, however long its texts and its name.
///
/// Requirement: S-032
/// Requirement: L-020
/// Requirement: S-016
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_with_one_entry_fits_in_one_packet() -> Result<(), Failure> {
    let test = test_name!("a_description_with_one_entry_fits_in_one_packet");
    let mut stand = Stand::plain_asker(test, SEED, wordy())?;
    let answers = describes(&mut stand, ASKER, 1, 1, &description_request(&[]))?;
    let boot_count = stand_boot(&mut stand)?;
    stand.check(
        &["S-016", "L-020"],
        "3.6, 5.2",
        "the whole description does not fit in one data packet",
        &told(&answers),
        answers == [Message::error(ExchangeId::new(boot_count, 1), code::RESPONSE_TOO_LONG)],
    )?;
    for (number, protocol) in (2..).zip([ECHO, LAMP, SENSOR, FILES]) {
        let answers = describes(&mut stand, ASKER, number, 1, &description_request(&[protocol]))?;
        let description = description_in(&answers);
        stand.check(
            &["S-032"],
            "5.2, 7.2",
            &format!("the description with one entry for {protocol:#06x} fits in one data packet"),
            &told(&answers),
            description.is_some_and(|description| {
                description.model.len() == MAX_DESCRIPTION_TEXT_LENGTH
                    && description.entries.iter().map(|entry| entry.number).collect::<Vec<_>>() == [protocol]
            }),
        )?;
    }
    let answers = describes(&mut stand, ASKER, 9, 2, &description_request(&[]))?;
    let entries = description_in(&answers).map(|description| description.entries.len());
    stand.check(
        &["S-031"],
        "5.2",
        "in two data packets the whole description fits",
        &format!("{entries:?} entries"),
        entries == Some(every_entry().len()),
    )?;
    stand.finish()
}

/// Fields that a later version adds to the request are skipped, and the answer has none.
///
/// Requirement: P-001
/// Requirement: P-002
/// Requirement: S-030
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fields_added_to_a_request_for_a_description_are_skipped() -> Result<(), Failure> {
    let test = test_name!("fields_added_to_a_request_for_a_description_are_skipped");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let body = [description_request(&[ECHO]), vec![0xEE; 5]].concat();
    let answers = describes(&mut stand, ASKER, 1, 1, &body)?;
    let entries = description_in(&answers).map(|description| description.entries);
    stand.check(
        &["P-001", "P-002"],
        "2.3",
        "the list is read and the bytes after it are skipped",
        &told(&answers),
        entries == Some(entries_of(&[ECHO])),
    )?;
    let long = [description_request(&[ECHO]), vec![0; MAX_PAYLOAD_LENGTH]].concat();
    let answers = describes(&mut stand, ASKER, 2, 1, &long)?;
    let boot_count = stand_boot(&mut stand)?;
    stand.check(
        &["S-030"],
        "5.2",
        "a request of two data packets is longer than the protocol has, whose requests are one long",
        &told(&answers),
        answers == [Message::error(ExchangeId::new(boot_count, 2), code::REQUEST_TOO_LONG)]
            || description_in(&answers).is_some(),
    )?;
    stand.finish()
}

/// The library asks another device of the library: about all, about some, about none it takes.
///
/// Requirement: S-030
/// Requirement: S-031
/// Requirement: L-001
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn two_devices_describe_themselves() -> Result<(), Failure> {
    let test = test_name!("two_devices_describe_themselves");
    let mut stand = Stand::both(test, SEED)?;
    let most: Vec<u16> = (LAMP..).take(MAX_ASKED_PROTOCOLS).collect();
    for asked in [&[][..], &[SENSOR, ECHO], &[UNDEFINED], &most] {
        let (status, exchange) = stand.ask_description(ASKER, ANSWERER, 1, asked)?;
        stand.sent("cpb_protocols_request_description", status)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["S-030", "S-031"],
            "5.2",
            &format!("asked about {} numbers, the other device lists those it takes", asked.len()),
            &told_outcome(ended.as_ref()),
            ended.is_some_and(|ended| {
                ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_DESCRIPTION
                    && ended.description.manufacturer == b"Example"
                    && ended.description.entries == entries_of(asked)
            }),
        )?;
    }
    let (status, _) = stand.ask_description(ASKER, ANSWERER, 1, &[ECHO; MAX_ASKED_PROTOCOLS + 1])?;
    stand.check(
        &[],
        "5.1",
        "more numbers than max_asked_protocols are refused",
        &format!("{status:?}"),
        status != OK,
    )?;
    stand.finish()
}

/// A description sent as a notification needs no permission back, and lists what the sender takes from the
/// receiver at that time.
///
/// Requirement: P-039
/// Requirement: L-041
/// Requirement: S-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_can_be_sent_unasked() -> Result<(), Failure> {
    let test = test_name!("a_description_can_be_sent_unasked");
    let mut stand = Stand::both(test, SEED)?;
    stand.permit(ANSWERER, ASKER, false)?;
    let mut expected = every_entry();
    for step in 0..2 {
        if step == 1 {
            let status = stand.set_taken_from(ASKER, LAMP, ANSWERER, false)?;
            stand.sent("cpb_protocols_set_taken_from", status)?;
            expected.retain(|entry| entry.number != LAMP);
        }
        let (status, id) = stand.send_description(ASKER, ANSWERER)?;
        stand.sent("cpb_protocols_send_description", status)?;
        stand.settle()?;
        let events = stand.events(ANSWERER)?;
        let held = matches!(events.as_slice(), [event] if event.exchange == id
            && matches!(&event.detail, Detail::Description(description)
                if description.entries == expected && description.model == b"Lamp 2"));
        stand.check(
            &["P-039", "L-041", "S-031"],
            "5.2",
            "the receiver is given the description of the sender",
            &format!("{events:?}"),
            held,
        )?;
    }
    stand.finish()
}

/// A device that takes no descriptions unasked discards them.
///
/// Requirement: P-029
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_nobody_wants_is_discarded() -> Result<(), Failure> {
    let test = test_name!("a_description_nobody_wants_is_discarded");
    let mut setup = everything();
    setup.description = setup.description.map(|description| DescriptionSetup {
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        longest_notification: 0,
        ..description
    });
    let mut stand = Stand::new(test, SEED, vec![Some(everything()), Some(setup)])?;
    let (status, _) = stand.send_description(ASKER, ANSWERER)?;
    stand.sent("cpb_protocols_send_description", status)?;
    stand.settle()?;
    let events = stand.events(ANSWERER)?;
    stand.check(&["P-029"], "3.8", "it is not given", &format!("{events:?}"), events.is_empty())?;
    stand.finish()
}

/// The bytes of a description with one entry list written by hand.
fn described(entries: &[u8]) -> Vec<u8> {
    let length = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    [vec![0, 0, 0], length.to_be_bytes().to_vec(), entries.to_vec()].concat()
}

/// One entry written by hand.
fn entry(number: u16, name: &[u8]) -> Vec<u8> {
    [number.to_be_bytes().to_vec(), 1_u32.to_be_bytes().to_vec(), short_string(name)].concat()
}

/// Descriptions that break Section 5.1, and what is wrong with each.
fn malformed() -> Vec<(&'static str, Vec<u8>)> {
    let (last, name): (u16, &[u8]) = (u16::MAX, b"com.example.x");
    let long_text = [short_string(&[b'x'; MAX_DESCRIPTION_TEXT_LENGTH + 1]), vec![0, 0, 0, 0]].concat();
    let whole = described(&entry(LAMP, name));
    let cut = |length: usize| whole.iter().take(length).copied().collect::<Vec<u8>>();
    let mut list_too_short = whole.clone();
    if let Some(byte) = list_too_short.get_mut(4) {
        *byte = byte.saturating_sub(1);
    }
    vec![
        ("no byte", Vec::new()),
        ("a text longer than the message", vec![9, b'x']),
        ("no list", vec![0, 0, 0]),
        ("half a length of the list", vec![0, 0, 0, 0]),
        ("a list longer than the message", cut(whole.len().saturating_sub(1))),
        ("a list that ends inside its entry", list_too_short),
        ("an entry without its name", described(&[0, 1, 0, 0, 0, 1])),
        ("a repeated number", described(&[entry(ECHO, b""), entry(ECHO, b"")].concat())),
        ("numbers that decrease", described(&[entry(TRANSFER_RECEIPT, b""), entry(ECHO, b"")].concat())),
        ("a private number without a name", described(&entry(PRIVATE_USE_FIRST, b""))),
        ("the last private number without a name", described(&entry(last, b""))),
        ("a name for a number that is not private", described(&entry(PRIVATE_USE_FIRST - 1, name))),
        ("a name with a space", described(&entry(LAMP, b"com.example lamp"))),
        ("a name that is not ASCII", described(&entry(LAMP, "com.example.l\u{e4}mp".as_bytes()))),
        ("a name with an underscore", described(&entry(LAMP, b"com.example.the_lamp"))),
        ("a text that is not UTF-8", [vec![1, 0xFF], vec![0, 0, 0, 0]].concat()),
        ("a text of 129 bytes", long_text),
    ]
}

/// A description that breaks its rules is not understood in a response and not given as a notification.
///
/// Requirement: S-029
/// Requirement: P-038
/// Requirement: P-052
/// Requirement: L-003
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_malformed_description_is_not_understood() -> Result<(), Failure> {
    let test = test_name!("a_malformed_description_is_not_understood");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    for (number, (what, body)) in (1..).zip(malformed()) {
        let (status, exchange) = stand.ask_description(ASKER, ANSWERER, 1, &[])?;
        stand.sent("cpb_protocols_request_description", status)?;
        stand.settle()?;
        stand.plain_messages(ANSWERER)?;
        stand.answers_plainly(DEVICE_DESCRIPTION, &Message::response(exchange, &body))?;
        let ended = stand.outcome(ASKER, exchange)?;
        stand.check(
            &["S-029", "P-038", "P-052", "L-003"],
            "3.5, 5.1, 9.5",
            &format!("a description with {what} is not understood"),
            &format!("{}: {}", hex(&body), told_outcome(ended.as_ref())),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD),
        )?;
        let id = ExchangeId::new(stand.state(ANSWERER)?.boot_count, number);
        stand.answers_plainly(DEVICE_DESCRIPTION, &Message::Notification { exchange: id, body: body.clone() })?;
        let events = stand.events(ASKER)?;
        stand.check(
            &["S-029", "P-038", "P-052"],
            "5.1",
            &format!("a notification with {what} is not given"),
            &format!("{events:?}"),
            events.is_empty(),
        )?;
    }
    stand.finish()
}

/// Descriptions at the edges of their rules are taken as they are.
///
/// Requirement: P-001
/// Requirement: P-037
/// Requirement: P-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_description_at_the_edge_of_its_rules_is_taken() -> Result<(), Failure> {
    let test = test_name!("a_description_at_the_edge_of_its_rules_is_taken");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    let longest_text = vec![b't'; MAX_DESCRIPTION_TEXT_LENGTH];
    let descriptions = [
        Description::default(),
        Description {
            manufacturer: longest_text.clone(),
            model: "\u{43b}\u{430}\u{43c}\u{43f}\u{430}".as_bytes().to_vec(),
            software_version: longest_text,
            entries: vec![
                Entry::new(0, 0, ""),
                Entry::new(PRIVATE_USE_FIRST - 1, u32::MAX, ""),
                Entry::new(PRIVATE_USE_FIRST, 0, "x"),
                Entry::new(u16::MAX, 1, &"a-Z.09".repeat(42)),
            ],
        },
    ];
    for description in descriptions {
        for added in [&[][..], &[0, 1, 2, 3]] {
            let (status, exchange) = stand.ask_description(ASKER, ANSWERER, 1, &[])?;
            stand.sent("cpb_protocols_request_description", status)?;
            stand.settle()?;
            stand.plain_messages(ANSWERER)?;
            let body = [description.write(), added.to_vec()].concat();
            stand.answers_plainly(DEVICE_DESCRIPTION, &Message::response(exchange, &body))?;
            let ended = stand.outcome(ASKER, exchange)?;
            stand.check(
                &["P-001", "P-037", "P-038"],
                "2.3, 5.1",
                &format!("a description with {} bytes after its fields is given by its fields", added.len()),
                &told_outcome(ended.as_ref()),
                ended.is_some_and(|ended| {
                    ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_DESCRIPTION && ended.description == description
                }),
            )?;
        }
    }
    stand.finish()
}

/// Texts and definitions that would make a description break its rules are refused.
///
/// Requirement: P-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_cannot_describe_itself_wrongly() -> Result<(), Failure> {
    let test = test_name!("a_device_cannot_describe_itself_wrongly");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let protocols = stand.protocols(ANSWERER)?;
    let long = "x".repeat(MAX_DESCRIPTION_TEXT_LENGTH + 1);
    for position in 0..3 {
        let mut texts = [None; 3];
        if let Some(text) = texts.get_mut(position) {
            *text = Some(long.as_str());
        }
        let status = protocols.set_texts(texts);
        stand.check(&[], "5.1", "a text of 129 bytes is refused", &format!("{status:?}"), status != OK)?;
    }
    let long_name: &'static str = Box::leak("n".repeat(256).into_boxed_str());
    let wrong = [
        (0xF010, None, "a private number without a name"),
        (0xF010, Some(""), "a private number with an empty name"),
        (0xF010, Some("com.example lamp"), "a name with a space"),
        (0xF010, Some("com.example.l\u{e4}mp"), "a name that is not ASCII"),
        (0xF010, Some(long_name), "a name of 256 bytes"),
        (0x0100, Some("com.example.lamp"), "a name for a number that is not private"),
    ];
    for (number, private_name, what) in wrong {
        let status = protocols.define_protocol(&Definition { number, private_name, ..lamp() });
        stand.check(
            &["P-038"],
            "5.1",
            &format!("{what} is refused"),
            &format!("{status:?}"),
            status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_INVALID_DEFINITION,
        )?;
    }
    let answers = describes(&mut stand, ASKER, 1, LONGEST_RESPONSE, &description_request(&[]))?;
    let description = description_in(&answers);
    stand.check(
        &["P-038"],
        "5.1",
        "the description is the one from before",
        &told(&answers),
        description
            .is_some_and(|description| description.manufacturer == b"Example" && description.entries == every_entry()),
    )?;
    stand.finish()
}
