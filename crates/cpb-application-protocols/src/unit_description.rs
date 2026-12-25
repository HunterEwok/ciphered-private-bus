// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Device Description (`application-protocols.md` 5 and Appendix A.2).

use cpb::codec::MAX_PAYLOAD_LENGTH;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

const LAMP_TEXTS: DescriptionTexts<'_> =
    DescriptionTexts { manufacturer: "Example", model: "Lamp 2", software_version: "" };

/// The number of the exchange of Appendix A.2.
const EXAMPLE: u32 = 44;

fn bench() -> Bench {
    let mut bench = Bench::new(limits());
    bench.protocols.set_description_texts(LAMP_TEXTS).unwrap();
    bench
}

/// The body of the response of Appendix A.2.
fn body_of_example() -> Vec<u8> {
    hex("07 4578616d706c65 06 4c616d702032 00 0025 0001 00000001 00 0002 00000001 00
         f001 00000004 10 636f6d2e6578616d706c652e6c616d70")
}

fn ask(bench: &mut Bench, asked: &[u16]) -> Result<ExchangeId, Refusal> {
    bench.protocols.request_description(&mut bench.device, NOW, &device(FIRST), 3, asked)
}

/// Gives the scripted device an answer with `body` in as many packets as it takes.
fn answer(bench: &mut Bench, exchange: ExchangeId, body: &[u8]) {
    let message = written(|buffer| message::write_response(buffer, exchange, body));
    let number = exchange.exchange_number.checked_add(1).unwrap();
    let length = message::packets_of(message.len());
    assert_eq!(bench.open(FIRST, number, length, DEVICE_DESCRIPTION), Handled::Taken);
    for (packet, payload) in (1..).zip(message.chunks(MAX_PAYLOAD_LENGTH)) {
        assert_eq!(bench.packet(FIRST, number, packet, packet == length, payload), Handled::Taken);
    }
}

#[test]
fn the_messages_of_appendix_a() {
    let request_of_example = hex("01 00000007 0000002c 00000003 00000001 00");
    let mut response_of_example = hex("02 00000007 0000002c");
    response_of_example.extend(body_of_example());

    // The device has just the protocols of the example.
    let mut device = Bench::new(limits()).device;
    let mut protocols = protocols_with(limits(), &device);
    let form = Form::Other { longest_transfer: 4 };
    let description = ProtocolDefinition::device_description(true, Notifications::NotTaken, 1);
    let lamp = ProtocolDefinition { number: LOCK, private_name: "com.example.lamp", form };
    for definition in [lamp, description, ProtocolDefinition::echo(true)] {
        protocols.define_protocol(&mut device, definition).unwrap();
    }
    protocols.set_description_texts(LAMP_TEXTS).unwrap();
    device.calls.clear();
    let mut bench = Bench { device, protocols };
    bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request_of_example);
    assert_eq!(bench.sent(), [response_of_example]);
}

#[test]
fn two_devices_describe_themselves() {
    let mut network = Network::new();
    let lamp = network.reference(LAMP);
    network.at(LAMP).1.set_description_texts(LAMP_TEXTS).unwrap();
    let texts = ["Example", "Lamp 2", ""].map(str::to_owned);
    let every = [
        (ECHO, 1, ""),
        (DEVICE_DESCRIPTION, 1, ""),
        (TRANSFER_RECEIPT, 1, ""),
        (LOCK, 3, "com.example.lock"),
        (MIXED, 2, "com.example.mixed"),
        (FILES, 8, "com.example.files"),
    ];
    let entries = |numbers: &[u16]| -> Vec<_> {
        let entries = every.iter().filter(|entry| numbers.contains(&entry.0));
        entries.map(|(number, length, name)| (*number, Some(*length), (*name).to_owned())).collect()
    };
    let all = every.map(|entry| entry.0);
    // A number that is repeated counts once, and one the device does not take has no entry.
    for (asked, told) in [(&[][..], &all[..]), (&[FILES, 9, ECHO, FILES], &[ECHO, FILES]), (&[9], &[])] {
        let (core, protocols, now) = network.at(PHONE);
        let exchange = protocols.request_description(core, now, &lamp, 1, asked).unwrap();
        network.run();
        let described = Seen::Description { exchange, texts: texts.clone(), protocols: entries(told) };
        assert_eq!(network.devices[PHONE].seen(), [described]);
    }
    assert_eq!(network.devices[LAMP].causes(), []);
    let phone = network.reference(PHONE);
    let (core, protocols, now) = network.at(LAMP);
    let exchange = protocols.send_description(core, now, &phone).unwrap();
    network.run();
    let described = Seen::Description { exchange, texts, protocols: entries(&all) };
    assert_eq!(network.devices[PHONE].seen(), [described]);
}

#[test]
fn a_device_is_told_only_what_is_taken_from_it() {
    let mut bench = bench();
    let form = Form::Other { longest_transfer: 0 };
    let nothing_taken = ProtocolDefinition { number: FILES, private_name: "com.example.files", form };
    bench.protocols.define_protocol(&mut bench.device, nothing_taken).unwrap();
    bench.protocols.define_protocol(&mut bench.device, ProtocolDefinition::echo(false)).unwrap();
    bench.protocols.set_taken_from(LOCK, &device(FIRST), false).unwrap();
    bench.sent();
    let told = [
        (FIRST, vec![DEVICE_DESCRIPTION, TRANSFER_RECEIPT, MIXED]),
        (SECOND, vec![DEVICE_DESCRIPTION, TRANSFER_RECEIPT, LOCK, MIXED]),
    ];
    for (sender, numbers) in told {
        bench.message(sender, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 3, &[0]));
        let sent = bench.sent();
        let description = DeviceDescription::read(&sent[0][EXCHANGE_HEADER_LENGTH..]).unwrap();
        assert_eq!(description.texts, LAMP_TEXTS);
        assert_eq!(description.protocols().map(|entry| entry.number).collect::<Vec<_>>(), numbers);
        assert_eq!(description.protocol(MIXED).map(|entry| entry.private_name), Some("com.example.mixed"));
        assert_eq!(description.protocol(ECHO), None);
    }
}

#[test]
fn a_question_that_breaks_the_specification_is_refused() {
    // Without the length of the list; half a number; less than the list.
    for body in [&[][..], &[1, 0], &[2, 0]] {
        let mut bench = bench();
        bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request(EXAMPLE, BOOT, 1, body));
        let malformed = error(EXAMPLE, ErrorCode::MALFORMED_REQUEST, Some(LogCause::MalformedBody));
        assert_eq!(bench.sent(), [malformed], "{body:?}");
        assert_eq!(bench.causes(), [LogCause::MalformedBody]);
    }
    let mut bench = bench();
    assert_eq!(bench.open(FIRST, 1, 2, DEVICE_DESCRIPTION), Handled::Taken);
    let _ = bench.packet(FIRST, 1, 1, false, &request(EXAMPLE, BOOT, 1, &[0]));
    assert_eq!(bench.sent(), [error(EXAMPLE, ErrorCode::REQUEST_TOO_LONG, Some(LogCause::RequestTooLong))]);
}

/// A device whose description for all protocols has `length` packets.
fn bench_with_long_description(length: usize) -> Bench {
    let mut bench = Bench::new(Limits { max_protocols: 32, ..limits() });
    let name: &str = Box::leak(format!("com.example.{}", "a".repeat(200)).into_boxed_str());
    let form = Form::Other { longest_transfer: 1 };
    let entries = length.saturating_mul(MAX_PAYLOAD_LENGTH).checked_div(name.len()).unwrap();
    for number in (PRIVATE_USE_FIRST..).skip(100).take(entries.checked_sub(2).unwrap()) {
        let definition = ProtocolDefinition { number, private_name: name, form };
        bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    }
    bench.device.calls.clear();
    bench
}

#[test]
fn a_description_longer_than_asked_or_than_the_memory_is_an_error() {
    let mut bench = bench_with_long_description(3);
    bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 2, &[0]));
    assert_eq!(bench.sent(), [error(1, ErrorCode::RESPONSE_TOO_LONG, Some(LogCause::ResponseTooLong))]);
    bench.message(FIRST, 2, DEVICE_DESCRIPTION, &request(2, BOOT, 3, &[0]));
    let sent = bench.sent();
    assert_eq!(sent.len(), 3);
    assert!(DeviceDescription::read(&sent.concat()[EXCHANGE_HEADER_LENGTH..]).is_some());

    let mut bench = bench_with_long_description(5);
    bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 9, &[0]));
    assert_eq!(bench.sent(), [error(1, ErrorCode::EXECUTION_FAILED, Some(LogCause::DescriptionTooLong))]);
    let unasked = bench.protocols.send_description(&mut bench.device, NOW, &device(FIRST));
    assert_eq!(unasked, Err(Refusal::TooLong));
    // About one protocol there is always an answer.
    bench.message(FIRST, 2, DEVICE_DESCRIPTION, &request(2, BOOT, 1, &[2, 0xF0, 0x01]));
    let sent = bench.sent();
    assert!(DeviceDescription::read(&sent[0][EXCHANGE_HEADER_LENGTH..]).unwrap().protocol(LOCK).is_some());
}

#[test]
fn a_description_that_fills_its_packet_exactly_fits() {
    /// Bytes of an entry with the longest name.
    const LONGEST_ENTRY: usize = 7 + MAX_PRIVATE_NAME_LENGTH;
    /// Bytes of the message with no text and no entry: its header, three lengths of texts and one of
    /// the list.
    const EMPTY_DESCRIPTION: usize = EXCHANGE_HEADER_LENGTH + 5;
    /// The entries with the longest names, and what is left for one more.
    const LONG_ENTRIES: usize = 3;
    const LEFT: usize = MAX_PAYLOAD_LENGTH - EMPTY_DESCRIPTION - LONG_ENTRIES * LONGEST_ENTRY;
    let name = |length: usize| -> &'static str {
        let prefix = "com.example.";
        let rest = length.checked_sub(prefix.len()).unwrap();
        Box::leak(format!("{prefix}{}", "a".repeat(rest)).into_boxed_str())
    };
    for (more, fits) in [(0, true), (1, false)] {
        // The memory for a message holds one packet as well.
        let mut bench = Bench::new(Limits { max_protocols: 32, longest_message_sent: 1, ..limits() });
        let long = [MAX_PRIVATE_NAME_LENGTH; LONG_ENTRIES].into_iter().chain([LEFT - 7 + more]);
        // The bytes of the four numbers.
        let mut asked = vec![8];
        for (number, length) in (0xF100_u16..).zip(long) {
            let form = Form::Other { longest_transfer: 1 };
            let definition = ProtocolDefinition { number, private_name: name(length), form };
            bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
            asked.extend(number.to_be_bytes());
        }
        bench.device.calls.clear();
        bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 1, &asked));
        let sent = bench.sent();
        if fits {
            assert_eq!(sent[0].len(), MAX_PAYLOAD_LENGTH);
            assert!(DeviceDescription::read(&sent[0][EXCHANGE_HEADER_LENGTH..]).is_some());
        } else {
            assert_eq!(sent, [error(1, ErrorCode::RESPONSE_TOO_LONG, Some(LogCause::ResponseTooLong))]);
        }
    }
}

#[test]
fn a_question_names_at_most_127_protocols() {
    let mut bench = bench();
    assert_eq!(ask(&mut bench, &[1; MAX_ASKED_PROTOCOLS + 1]), Err(Refusal::TooLong));
    ask(&mut bench, &[1; MAX_ASKED_PROTOCOLS]).unwrap();
    assert_eq!(bench.sent()[0].len(), 272);
}

#[test]
fn a_description_is_checked_before_the_application_gets_it() {
    let correct = body_of_example();
    assert!(DeviceDescription::read(&correct).is_some());
    let entry = |number: u16, name: &str| {
        let mut bytes = number.to_be_bytes().to_vec();
        bytes.extend([0; 4]);
        bytes.push(u8::try_from(name.len()).unwrap());
        bytes.extend(name.as_bytes());
        bytes
    };
    let with_entries = |entries: &[Vec<u8>]| {
        let entries = entries.concat();
        let mut bytes = vec![0; 3];
        bytes.extend(u16::try_from(entries.len()).unwrap().to_be_bytes());
        bytes.extend(entries);
        bytes
    };
    let stated = with_entries(&[entry(1, ""), entry(0xFFFF, "a-b.C9")]);
    let read = DeviceDescription::read(&stated).unwrap();
    assert_eq!(read.protocol(1).map(|entry| entry.max_transfer_length), Some(None));

    let mut text_too_long = vec![129];
    text_too_long.extend([b'a'; 129]);
    text_too_long.extend([0; 4]);
    let mut wrong = vec![
        text_too_long,
        // Not UTF-8.
        vec![1, 0xFF, 0, 0, 0, 0],
        // Not in increasing order, repeated, a name without need, no name, a character it cannot have.
        with_entries(&[entry(2, ""), entry(1, "")]),
        with_entries(&[entry(1, ""), entry(1, "")]),
        with_entries(&[entry(1, "com.example.echo")]),
        with_entries(&[entry(LOCK, "")]),
        with_entries(&[entry(LOCK, "com.example_lock")]),
    ];
    wrong.extend((0..correct.len()).map(|length| correct[..length].to_vec()));
    for body in wrong {
        assert_eq!(DeviceDescription::read(&body), None, "{body:?}");
        let mut bench = bench();
        let exchange = ask(&mut bench, &[]).unwrap();
        answer(&mut bench, exchange, &body);
        assert_eq!(bench.seen(), [Seen::NotUnderstood { exchange }]);
        // Unasked.
        let message = notification(1, &body);
        bench.causes();
        bench.message(SECOND, 1, DEVICE_DESCRIPTION, &message);
        assert_eq!((bench.seen(), bench.causes()), (vec![], vec![LogCause::MalformedBody]));
    }
}

/// A later version of the protocol adds fields at the end (`application-protocols.md` 2.3).
#[test]
fn the_bytes_after_the_known_fields_are_skipped() {
    let correct = body_of_example();
    let longer = [&correct[..], b"added"].concat();
    let mut bench = bench();
    let exchange = ask(&mut bench, &[]).unwrap();
    answer(&mut bench, exchange, &correct);
    let known = bench.seen();
    assert!(matches!(known.as_slice(), [Seen::Description { .. }]), "{known:?}");
    let exchange = ask(&mut bench, &[]).unwrap();
    answer(&mut bench, exchange, &longer);
    assert!(matches!(bench.seen().as_slice(), [Seen::Description { .. }]));
    assert_eq!(DeviceDescription::read(&longer), DeviceDescription::read(&correct));

    bench.sent();
    bench.message(SECOND, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 1, &[0]));
    bench.message(THIRD, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 1, &[0, 1, 2, 3]));
    let sent = bench.sent();
    assert_eq!(sent[0], sent[1]);
}

#[test]
fn a_long_description_is_put_together_and_checked() {
    let mut other = bench_with_long_description(3);
    other.message(FIRST, 1, DEVICE_DESCRIPTION, &request(1, BOOT, 3, &[0]));
    let body = other.sent().concat()[EXCHANGE_HEADER_LENGTH..].to_vec();
    let mut bench = bench();
    let exchange = ask(&mut bench, &[]).unwrap();
    answer(&mut bench, exchange, &body);
    let events = bench.seen();
    let [Seen::Description { protocols, .. }] = events.as_slice() else { panic!("{events:?}") };
    assert!(protocols.len() > 10);

    let exchange = ask(&mut bench, &[]).unwrap();
    answer(&mut bench, exchange, &body[..body.len() - 1]);
    assert_eq!(bench.seen(), [Seen::NotUnderstood { exchange }]);
    assert!(bench.protocols.tables.incoming.iter().all(Option::is_none));
}

#[test]
fn texts_that_are_too_long_are_refused() {
    let mut bench = bench();
    let text: &str = Box::leak("a".repeat(MAX_DESCRIPTION_TEXT_LENGTH + 1).into_boxed_str());
    for texts in [
        DescriptionTexts { manufacturer: text, ..LAMP_TEXTS },
        DescriptionTexts { model: text, ..LAMP_TEXTS },
        DescriptionTexts { software_version: text, ..LAMP_TEXTS },
    ] {
        assert_eq!(bench.protocols.set_description_texts(texts), Err(Refusal::TooLong));
    }
    let longest = DescriptionTexts { model: &text[1..], ..LAMP_TEXTS };
    assert_eq!(bench.protocols.set_description_texts(longest), Ok(()));
}

#[test]
fn the_application_does_not_write_these_messages_itself() {
    let mut bench = bench();
    let notified = bench.protocols.send_notification(&mut bench.device, NOW, &device(FIRST), DEVICE_DESCRIPTION, b"");
    assert_eq!(notified, Err(Refusal::UnknownProtocol));
}

/// The length of the list of entries is stated in two bytes (`application-protocols.md` 5.1).
#[test]
fn a_description_whose_list_is_too_long_to_state_is_an_error() {
    const ENOUGH_ENTRIES: usize = 251;
    const PACKETS_FOR_ALL: u32 = 80;
    let memory =
        Limits { max_protocols: 300, longest_message_sent: PACKETS_FOR_ALL, max_outgoing_messages: 1, ..limits() };
    let mut bench = Bench::new(memory);
    let name: &str = Box::leak(format!("com.{}", "a".repeat(MAX_PRIVATE_NAME_LENGTH - 4)).into_boxed_str());
    let form = Form::Other { longest_transfer: 1 };
    for number in (PRIVATE_USE_FIRST..).skip(100).take(ENOUGH_ENTRIES) {
        let definition = ProtocolDefinition { number, private_name: name, form };
        bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
    }
    let kept = bench.protocols.send_notification(&mut bench.device, NOW, &device(FIRST), LOCK, b"on").unwrap();
    let unasked = bench.protocols.send_description(&mut bench.device, NOW, &device(FIRST));
    assert_eq!(unasked, Err(Refusal::TooLong));
    // The call that was refused has changed nothing.
    assert_eq!(bench.protocols.repeat_notification(&mut bench.device, NOW, kept), Ok(()));
    bench.sent();
    bench.message(FIRST, 1, DEVICE_DESCRIPTION, &request(1, BOOT, PACKETS_FOR_ALL, &[0]));
    assert_eq!(bench.sent(), [error(1, ErrorCode::EXECUTION_FAILED, Some(LogCause::DescriptionTooLong))]);
}

#[test]
fn the_first_malformed_entry_ends_the_entries() {
    let echo = "0001 00000001 00";
    let malformed = [
        // A protocol for private use without a name, and any other with one.
        "f001 00000001 00",
        "0002 00000001 01 61",
        // A name with a character that no name has, or that is not UTF-8.
        "f001 00000001 03 612062",
        "f001 00000001 01 ff",
        // A name longer than what is left.
        "f001 00000001 ff 61",
    ];
    for entry in malformed {
        let bytes = hex(&[echo, entry, echo].concat());
        let numbers: Vec<_> = ProtocolEntries::new(&bytes).map(|entry| entry.number).collect();
        assert_eq!(numbers, [ECHO], "{entry}");
        let mut entries = ProtocolEntries::new(&bytes);
        assert_eq!(entries.by_ref().count(), 1);
        assert_eq!(entries.as_bytes(), b"", "{entry}");
    }
}
