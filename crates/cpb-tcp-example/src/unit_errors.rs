// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use cpb::status::Status;
use cpb_application_protocols::Refusal;

use super::*;
use crate::failure::Cause;
use crate::unit_support::TestDirectory;

fn failure() -> Failure {
    let error = io::Error::from(io::ErrorKind::ConnectionRefused);
    Failure::system("The other device does not answer.", "connect to 192.0.2.1:47700", error)
}

fn shown(errors: &mut Errors, failure: &Failure) -> String {
    let mut screen = Vec::new();
    errors.show_on(failure, &mut screen).unwrap();
    String::from_utf8(screen).unwrap()
}

const CAUSE: &str = "std::io::Error, kind ConnectionRefused: connection refused; connect to 192.0.2.1:47700";

#[test]
fn the_build_chooses_the_details_and_the_option_overrides_a_release_build() {
    assert_eq!(Details::of_build(true, false), Details::Shown);
    assert_eq!(Details::of_build(false, false), Details::InLogOnly);
    assert_eq!(Details::of_build(false, true), Details::Shown);
}

#[test]
fn details_stand_under_the_phrase_and_in_the_log() {
    let directory = TestDirectory::new("details-shown");
    let mut errors = Errors::new(Details::Shown);
    errors.open_log(&directory.path().join("log")).unwrap();
    assert_eq!(shown(&mut errors, &failure()), format!("error: The other device does not answer.\n  {CAUSE}\n"));
    let log = std::fs::read_to_string(directory.path().join("log")).unwrap();
    assert!(log.contains("The other device does not answer.") && log.contains(CAUSE), "{log}");
}

#[test]
fn without_details_only_the_phrase_is_shown_and_the_cause_is_in_the_log() {
    let directory = TestDirectory::new("details-in-log");
    let mut errors = Errors::new(Details::InLogOnly);
    errors.open_log(&directory.path().join("log")).unwrap();
    assert_eq!(shown(&mut errors, &failure()), "error: The other device does not answer.\n");
    let log = std::fs::read_to_string(directory.path().join("log")).unwrap();
    assert!(log.contains("The other device does not answer.") && log.contains(CAUSE), "{log}");
}

#[test]
fn a_cause_that_no_log_takes_is_shown_in_every_build() {
    let mut errors = Errors::new(Details::InLogOnly);
    assert_eq!(shown(&mut errors, &failure()), format!("error: The other device does not answer.\n  {CAUSE}\n"));
}

#[test]
fn what_the_program_waits_for_is_not_called_an_error_and_its_cause_is_kept() {
    let directory = TestDirectory::new("wait-told");
    let mut errors = Errors::new(Details::InLogOnly);
    errors.open_log(&directory.path().join("log")).unwrap();
    let mut screen = Vec::new();
    errors.tell_wait_on(&failure(), &mut screen).unwrap();
    assert_eq!(String::from_utf8(screen).unwrap(), "The other device does not answer.\n");
    let log = std::fs::read_to_string(directory.path().join("log")).unwrap();
    assert!(log.contains("waiting: The other device does not answer.") && log.contains(CAUSE), "{log}");

    let mut errors = Errors::new(Details::Shown);
    let mut screen = Vec::new();
    errors.tell_wait_on(&failure(), &mut screen).unwrap();
    assert_eq!(String::from_utf8(screen).unwrap(), format!("The other device does not answer.\n  {CAUSE}\n"));
}

#[test]
fn a_cause_names_the_type_the_code_and_the_text() {
    let status = Cause::LogicalDevice { status: Status::Capacity, record: "a table is full".to_owned() };
    assert_eq!(status.to_string(), "cpb::Status, CPB_STATUS_CAPACITY (17): a table is full");
    assert_eq!(
        Failure::refused(Refusal::NoPeerSession).cause.to_string(),
        "cpb_application_protocols::Refusal, NoPeerSession: there is no pipe to a session of the other device"
    );
}

#[test]
fn a_note_goes_into_the_log() {
    const NOTE: &str = "connection 1: opened";
    let directory = TestDirectory::new("note");
    let mut errors = Errors::new(Details::InLogOnly);
    errors.open_log(&directory.path().join("log")).unwrap();
    errors.note(NOTE);
    assert!(std::fs::read_to_string(directory.path().join("log")).unwrap().contains(NOTE));
}

#[test]
fn entries_that_others_cause_are_limited_and_each_kind_for_itself() {
    const MANY: usize = 1000;
    let directory = TestDirectory::new("frequent");
    let mut errors = Errors::new(Details::InLogOnly);
    errors.open_log(&directory.path().join("log")).unwrap();
    let taken = (0..MANY).filter(|_| errors.note_frequent(Frequent::DiscardedMessage, "discarded")).count();
    assert!(taken < MANY);
    assert!(errors.note_frequent(Frequent::Connection, "a connection"));
    let log = std::fs::read_to_string(directory.path().join("log")).unwrap();
    assert_eq!(log.lines().count(), taken + 1);
}

#[test]
fn a_refusal_that_only_a_new_session_ends_says_so() {
    for refusal in [Refusal::ExchangeNumbersUsed, Refusal::SessionBeganBefore] {
        assert!(Failure::refused(refusal).phrase.contains("start it again"), "{refusal:?}");
    }
    assert_eq!(Failure::refused(Refusal::LogicalDevice(Status::GroupClosed)).phrase, "The group is closed.");
}
