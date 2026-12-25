// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use core::num::NonZeroU16;

use cpb_application_protocols::{Refusal, Unknown};

use super::*;

const TRANSFER: TransferName = TransferName { boot_count: 1, group_state_number: 1, transfer_number: 1 };
const EXCHANGE: ExchangeId = ExchangeId { boot_count: 1, exchange_number: 1 };

fn receipt() -> Question {
    Question::Receipt { transfer: TRANSFER, text: "the first".to_owned() }
}

/// The error for a question of a kind that was given up, with the refusal if that ended it.
fn given_up(question: Question, refusal: Option<Refusal>) -> Failure {
    let mut exchanges = Exchanges::default();
    exchanges.add(0, EXCHANGE, KeyReference::NONE, question);
    let waiting = exchanges.take(EXCHANGE).unwrap();
    unknown_outcome("Lamp", &GivenUp { waiting, unknown: Unknown { copies: 5, cause: None }, refusal })
}

#[test]
fn an_answer_about_a_text_names_the_text() {
    for (answer, line) in [
        (TransferReceipt::Complete, "the text \"the first\" arrived whole"),
        (TransferReceipt::Incomplete, "the text \"the first\" has not arrived whole yet"),
        (TransferReceipt::Unknown, "it knows nothing of the text \"the first\", which may have arrived or not"),
    ] {
        assert_eq!(lines_of(TRANSFER_RECEIPT, &receipt(), &Outcome::Receipt(answer)).unwrap(), [line]);
    }
    let failure = given_up(receipt(), None);
    assert_eq!(failure.phrase, "Lamp did not answer. The text \"the first\" may have arrived or not.");
}

#[test]
fn a_refusal_of_this_device_is_not_told_as_silence_of_the_other() {
    let failure = given_up(Question::Echo, Some(Refusal::NotPermitted));
    assert_eq!(failure.phrase, "The group does not permit these two devices to exchange this.");
    let cause = failure.cause.to_string();
    assert!(cause.contains("NotPermitted") && cause.contains("after 5 copies"), "{cause}");
    let failure = given_up(Question::Note, Some(Refusal::PeerKeyCopied));
    assert!(failure.phrase.ends_with("It may have shown the note or not."), "{}", failure.phrase);
    assert_eq!(given_up(Question::Echo, None).phrase, "Lamp did not answer.");
}

#[test]
fn only_what_a_device_states_of_its_kind_is_shown() {
    const LAPTOP: u16 = 0x0083;
    let laptop = DeviceKind { appearance: NonZeroU16::new(LAPTOP), os_name: "macos", os_version: "26.2\n" };
    let shown = ["kind of device laptop", "operating system \"macos\"", "operating system version \"26.2\\n\""];
    assert_eq!(kind_lines(&laptop), shown);
    assert!(kind_lines(&DeviceKind::default()).is_empty());
    let unknown = DeviceKind { appearance: NonZeroU16::new(u16::MAX), ..DeviceKind::default() };
    assert!(kind_lines(&unknown).is_empty());
}
