// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the library says about itself, and what it refuses (`include/cpb_application_protocols.h`).

use std::collections::BTreeSet;

use cpb_application_protocols_sys::{
    CPB_PROTOCOLS_API_VERSION, cpb_exchange_error_code, cpb_exchange_outcome, cpb_notifications_taken,
    cpb_protocol_form, cpb_protocols_status, cpb_request_mode,
};
use cpb_application_protocols_tests::library::{
    calls_with_null, error_name, may_pass, memory_size, status_text, version,
};
use cpb_application_protocols_tests::messages::{ECHO, ExchangeId, Message, TransferName, code};
use cpb_application_protocols_tests::protocols::{
    AT_MOST_ONCE, Definition, ModeRule, Offered, Protocols, configuration,
};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, ended_with, lamp_body, told, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, OK, Stand, everything, lamp, limits, suite_of_the_run};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::World;
use cpb_simulator::device::DeviceConfig;

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4252;

type Status = cpb_protocols_status;

/// Checks what the library says without a device.
fn check_alone(test: &str, expected: &str, observed: &str, held: bool) -> Result<(), Failure> {
    let claim = Claim { test, requirements: &[], section: "1", expected, strength: Strength::Required };
    check(&World::new(SEED), claim, observed, held)
}

/// The library is of the version of this header.
#[test]
fn the_library_has_the_version_of_its_header() -> Result<(), Failure> {
    let test = test_name!("the_library_has_the_version_of_its_header");
    let version = version();
    check_alone(test, "the version of the header", &format!("{version:#x}"), version == CPB_PROTOCOLS_API_VERSION)
}

/// Every status has a text of its own, and the assigned error codes have the names of the document.
#[test]
fn every_status_has_its_text() -> Result<(), Failure> {
    let test = test_name!("every_status_has_its_text");
    let texts: BTreeSet<String> = Status::ALL.iter().map(|status| status_text(*status)).collect();
    check_alone(
        test,
        "a text for each status, no two the same",
        &format!("{} texts for {} statuses", texts.len(), Status::ALL.len()),
        texts.len() == Status::ALL.len() && !texts.contains(""),
    )?;
    let unknown = status_text(cpb_protocols_status(u32::MAX));
    check_alone(test, "a text for a value that is no status", &unknown, !unknown.is_empty())
}

/// The error codes have the names of the document; the others have a common one.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn every_error_code_has_its_name() -> Result<(), Failure> {
    let test = test_name!("every_error_code_has_its_name");
    let names = [
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_MALFORMED_REQUEST, "malformed_request"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_NOT_SUPPORTED, "not_supported"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_NOT_ALLOWED, "not_allowed"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_REQUEST_TOO_LONG, "request_too_long"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_BUSY, "busy"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG, "response_too_long"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_EXECUTION_FAILED, "execution_failed"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_RESPONSE_NOT_KEPT, "response_not_kept"),
        (cpb_exchange_error_code::CPB_EXCHANGE_ERROR_OUTCOME_UNKNOWN, "outcome_unknown"),
    ];
    for (code, expected) in names {
        let name = error_name(u16::try_from(code.0).unwrap_or_default());
        check_alone(test, &format!("the name {expected}"), &name, name == expected)?;
    }
    let others = [0, code::FIRST_UNASSIGNED, code::LAST_UNASSIGNED].map(error_name);
    let known = names.map(|(_, name)| name.to_owned());
    check_alone(
        test,
        "one name for the codes that are not assigned, and none of an assigned code",
        &format!("{others:?}"),
        others.iter().all(|name| !name.is_empty() && !known.contains(name))
            && others.iter().collect::<BTreeSet<_>>().len() == 1,
    )
}

/// What a person or a change in the program must put right does not pass by itself. A full place does, and so
/// does the revocation of a key, which a later group state certificate can take back (api.md A.4).
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_status_says_whether_it_passes() -> Result<(), Failure> {
    let test = test_name!("a_status_says_whether_it_passes");
    let passes = [
        Status::CPB_PROTOCOLS_STATUS_NO_ROOM,
        Status::CPB_PROTOCOLS_STATUS_CORE_BUSY,
        Status::CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED,
    ];
    let stays = [
        Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL,
        Status::CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY,
        Status::CPB_PROTOCOLS_STATUS_WRONG_STATE,
        Status::CPB_PROTOCOLS_STATUS_INVALID_DEFINITION,
        Status::CPB_PROTOCOLS_STATUS_TOO_LONG,
        Status::CPB_PROTOCOLS_STATUS_CORE_REFUSED,
    ];
    for (statuses, expected) in [(&passes[..], true), (&stays[..], false)] {
        for status in statuses {
            let said = may_pass(*status);
            check_alone(test, &format!("may pass: {expected}"), &format!("{status:?}: {said}"), said == expected)?;
        }
    }
    Ok(())
}

/// Every call given NULL for what must not be NULL refuses.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_null_pointer_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_null_pointer_is_refused");
    let config = configuration(limits(), &DeviceConfig::new(suite_of_the_run()?).limits);
    for (call, status) in calls_with_null(&config) {
        let refused = status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
        check_alone(test, "CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT", &format!("{call}: {status:?}"), refused)?;
    }
    Ok(())
}

/// A configuration of another structure or of limits beyond the address space is refused.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_configuration_that_cannot_be_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_configuration_that_cannot_be_is_refused");
    let good = configuration(limits(), &DeviceConfig::new(suite_of_the_run()?).limits);
    let (status, size) = memory_size(&good);
    check_alone(test, "a size for the limits of the tests", &format!("{status:?} {size}"), status == OK && size > 0)?;
    let mut small = good;
    small.struct_size = small.struct_size.saturating_sub(1);
    let (status, _) = memory_size(&small);
    let invalid = Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    check_alone(test, "a smaller structure is refused", &format!("{status:?}"), status == invalid)?;
    let mut huge = good;
    huge.limits.max_incoming_messages = u32::MAX;
    huge.limits.longest_message_taken = u32::MAX;
    let (status, _) = memory_size(&huge);
    let too_small = Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL;
    check_alone(test, "limits beyond the address space are refused", &format!("{status:?}"), status == too_small)
}

/// Memory a byte too small or off its alignment is refused.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn memory_that_does_not_fit_is_refused() -> Result<(), Failure> {
    let test = test_name!("memory_that_does_not_fit_is_refused");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let position = stand.position(ASKER)?;
    let core = stand.world.devices.get(position).ok_or("no such device")?.config.limits;
    let config = configuration(limits(), &core);
    let cases = [
        (Offered::OneByteShort, Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL),
        (Offered::OffItsAlignment, Status::CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY),
    ];
    for (offered, expected) in cases {
        let device = stand.world.devices.get_mut(position).ok_or("no such device")?;
        let refused = Protocols::make(Some(device), &config, offered).err();
        stand.check(&[], "1", &format!("{expected:?}"), &format!("{refused:?}"), refused == Some(expected))?;
    }
    stand.finish()
}

/// Definitions that break the document or do not fit in the memory are refused, and those before stay.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_wrong_definition_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_wrong_definition_is_refused");
    let mut stand = Stand::plain_asker(test, SEED, everything())?;
    let protocols = stand.protocols(ANSWERER)?;
    let another = Definition { number: 0xF010, private_name: Some("com.example.another"), ..lamp() };
    let wrong = [
        (Definition { form: cpb_protocol_form(0), ..another.clone() }, "a form that is not assigned"),
        (
            Definition { longest_request: limits().longest_message_taken + 1, ..another.clone() },
            "requests longer than the memory for one",
        ),
        (
            Definition { longest_notification: limits().longest_message_taken + 1, ..another.clone() },
            "notifications longer than the memory for one",
        ),
        (
            Definition { notifications: cpb_notifications_taken(u32::MAX), ..another.clone() },
            "notifications of a value that is not assigned",
        ),
        (
            Definition { mode: ModeRule::Every(cpb_request_mode(u32::MAX)), ..another.clone() },
            "a mode that is not assigned",
        ),
    ];
    for (definition, what) in wrong {
        let status = protocols.define_protocol(&definition);
        stand.check(
            &[],
            "3, 5.1",
            &format!("a definition with {what} is refused"),
            &format!("{status:?}"),
            [Status::CPB_PROTOCOLS_STATUS_INVALID_DEFINITION, Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT]
                .contains(&status),
        )?;
    }
    let request = stand.lamp_request(AT_MOST_ONCE, 1, b"on")?;
    let (executed, answers) = stand.asks_and_is_served(LAMP, &request)?;
    stand.check(&[], "3.6", "the protocols before are served as before", &told(&answers), executed == 1)?;
    stand.finish()
}

/// More protocols than the memory has places for are refused; one defined anew takes the place it has.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn protocols_beyond_the_limit_are_refused() -> Result<(), Failure> {
    let test = test_name!("protocols_beyond_the_limit_are_refused");
    let mut setup = everything();
    setup.limits.max_protocols = 6;
    let mut stand = Stand::plain_asker(test, SEED, setup)?;
    let protocols = stand.protocols(ANSWERER)?;
    let one_more = Definition { number: 0xF010, private_name: Some("com.example.another"), ..lamp() };
    let status = protocols.define_protocol(&one_more);
    stand.check(&[], "1", "a seventh protocol has no place", &format!("{status:?}"), status != OK)?;
    let status = protocols.define_protocol(&Definition { longest_request: 1, ..lamp() });
    stand.check(&[], "1", "a protocol is defined anew", &format!("{status:?}"), status == OK)?;
    let long = stand.lamp_request(AT_MOST_ONCE, 1, &[0; 1024])?;
    let answers = stand.asks(LAMP, &long)?;
    let too_long = code::REQUEST_TOO_LONG;
    stand.check(
        &["L-018"],
        "3.6",
        "the shorter limit applies from now on",
        &told(&answers),
        answers == [Message::error(long.exchange, too_long)],
    )?;
    stand.finish()
}

/// Wiped protocols hold nothing but the mark, and refuse every call.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn wiped_protocols_hold_nothing() -> Result<(), Failure> {
    /// The most bytes a mark takes.
    const LONGEST_MARK: usize = 64;
    let test = test_name!("wiped_protocols_hold_nothing");
    let mut stand = Stand::both(test, SEED)?;
    stand.sends_lamp(1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.settle()?;
    let protocols = stand.protocols(ANSWERER)?;
    let (status, left) = protocols.wipe();
    stand.check(
        &[],
        "1",
        "the memory is zero but for a mark",
        &format!("{status:?}, {left} bytes are not zero"),
        status == OK && left <= LONGEST_MARK,
    )?;
    let wrong_state = Status::CPB_PROTOCOLS_STATUS_WRONG_STATE;
    let (again, _) = protocols.wipe();
    let calls = [
        ("cpb_protocols_wipe", again),
        ("cpb_protocols_define_protocol", protocols.define_protocol(&lamp())),
        ("cpb_protocols_send_echo", stand.echo(ANSWERER, ASKER, b"ping")?.0),
        ("cpb_protocols_request_receipt", stand.ask_receipt(ANSWERER, ASKER, TransferName::default())?.0),
        ("cpb_protocols_set_taken_from", stand.set_taken_from(ANSWERER, LAMP, ASKER, false)?),
    ];
    for (call, status) in calls {
        stand.check(
            &[],
            "1",
            "CPB_PROTOCOLS_STATUS_WRONG_STATE",
            &format!("{call}: {status:?}"),
            status == wrong_state,
        )?;
    }
    stand.finish()
}

/// Names of nothing the library holds are refused by every call that takes one.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_name_of_nothing_held_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_name_of_nothing_held_is_refused");
    let mut stand = Stand::both(test, SEED)?;
    let nothing = ExchangeId::new(u32::MAX, u32::MAX);
    let calls = [
        ("cpb_protocols_repeat_request", stand.repeat(ASKER, nothing)?.0),
        ("cpb_protocols_repeat_notification", stand.repeat_notification(ASKER, nothing)?),
        ("cpb_protocols_stop_waiting", stand.stop_waiting(ASKER, nothing)?.0),
        ("cpb_protocols_get_request_message", stand.request_message(ASKER, nothing)?.0),
        ("cpb_protocols_get_request_body", stand.request_body(ASKER, u64::MAX)?.0),
        ("cpb_protocols_get_notification_transfer", stand.notification_transfer(ASKER, nothing)?.0),
        ("cpb_protocols_discard_transfer", stand.discard_transfer(ASKER, ANSWERER, u32::MAX)?),
    ];
    let not_held = Status::CPB_PROTOCOLS_STATUS_NOT_HELD;
    for (call, status) in calls {
        stand.check(&[], "3", "CPB_PROTOCOLS_STATUS_NOT_HELD", &format!("{call}: {status:?}"), status == not_held)?;
    }
    stand.finish()
}

/// A call for a protocol of the other form is refused.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_call_for_the_other_form_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_call_for_the_other_form_is_refused");
    let mut stand = Stand::both(test, SEED)?;
    let calls = [
        ("a request in another form", stand.request(ASKER, ANSWERER, FILES, 1, b"on")?.0),
        ("a notification in another form", stand.notify(ASKER, ANSWERER, FILES, b"on")?.0),
        ("a request of the application in Echo", stand.request(ASKER, ANSWERER, ECHO, 1, b"on")?.0),
        ("a transfer of Request and Response", stand.open_transfer(ASKER, ANSWERER, 1, LAMP)?.0),
        ("a transfer of Echo", stand.open_transfer(ASKER, ANSWERER, 1, ECHO)?.0),
    ];
    let unknown = Status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL;
    for (call, status) in calls {
        stand.check(
            &[],
            "3.2",
            "CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL",
            &format!("{call}: {status:?}"),
            status == unknown,
        )?;
    }
    stand.finish()
}

/// Protocols made in a running session send nothing that needs an exchange number and execute nothing at
/// most once, until the next session.
///
/// Requirement: S-008
/// Requirement: S-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn protocols_made_in_a_running_session_wait_for_the_next() -> Result<(), Failure> {
    let test = test_name!("protocols_made_in_a_running_session_wait_for_the_next");
    let mut stand = Stand::both(test, SEED)?;
    stand.make_again(ASKER)?;
    let (status, _) = stand.echo(ASKER, ANSWERER, b"ping")?;
    let expected = Status::CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE;
    stand.check(&["S-004"], "3.3", &format!("{expected:?}"), &format!("{status:?}"), status == expected)?;
    let (status, _) = stand.request(ANSWERER, ASKER, LAMP, 1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    stand.sent("cpb_protocols_send_request", status)?;
    stand.settle()?;
    let executed = stand.requests(ASKER)?.len();
    stand.check(
        &["S-008"],
        "3.7",
        "a request of the mode at most once is not executed, since what was executed before is not known",
        &format!("executed {executed} times"),
        executed == 0,
    )?;
    stand.new_session(ASKER)?;
    let (status, exchange) = stand.echo(ASKER, ANSWERER, b"ping")?;
    stand.sent("cpb_protocols_send_echo", status)?;
    stand.settle()?;
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(
        &["S-004"],
        "3.3",
        "in the next session exchanges begin again",
        &told_outcome(ended.as_ref()),
        ended_with(ended.as_ref(), cpb_exchange_outcome::CPB_EXCHANGE_OUTCOME_ECHO),
    )?;
    stand.finish()
}
