// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The examples of application-protocols.md Appendix A, byte for byte, in both directions: the
//! library answers the requests as written there, and takes the answers as written there.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_request_execution, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, ECHO, Entry, TRANSFER_RECEIPT, code, from_hex, hex,
};
use cpb_application_protocols_tests::protocols::{Definition, DescriptionSetup, DeviceKind, Ended, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, LAMP_NAME, OK, Stand, everything, files, lamp};
use cpb_application_protocols_tests::test_name;
use cpb_application_protocols_tests::wire::Taken;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x4150_5042;
/// The boot counts of the examples.
const ASKER_BOOT_COUNT: u32 = 7;
const ANSWERER_BOOT_COUNT: u32 = 3;
/// The group state and the transfer of A.3.
const GROUP_STATE_NUMBER: u32 = 12;
const TRANSFER_NUMBER: u32 = 5;
/// The longest request of the lamp of A.2, in data packets.
const LAMP_LENGTH: u32 = 4;
/// The kind of the lamp of A.2 and its operating system.
const DESK_LIGHT: u16 = 0x0585;
const OS_NAME: &str = "linux";
const OS_VERSION: &str = "6.12";

const ECHO_REQUEST: &str = "01 00000007 0000002a 00000003 00000001 cafe";
const ECHO_RESPONSE: &str = "02 00000007 0000002a cafe";
const DESCRIPTION_REQUEST: &str = "01 00000007 0000002c 00000003 00000001 00";
const DESCRIPTION_RESPONSE: &str = "02 00000007 0000002c 07 4578616d706c65 06 4c616d702032 00 0025 \
                                    0001 00000001 00 0002 00000001 00 \
                                    f001 00000004 10 636f6d2e6578616d706c652e6c616d70 \
                                    0585 05 6c696e7578 04 362e3132";
const RECEIPT_REQUEST: &str = "01 00000007 0000002b 00000003 00000001 00000007 0000000c 00000005";
const RECEIPT_RESPONSE: &str = "02 00000007 0000002b 01";
const ERROR: &str = "03 00000007 0000002e 0005";
/// A request to which the error of A.4 is the answer: at most once, for any body.
const LAMP_REQUEST: &str = "01 00000007 0000002e 00000003 00000001 02";

/// The device of A.2, which takes the transfer of A.3 too where it is asked for a receipt.
fn device_of_the_examples(with_receipts: bool) -> Setup {
    let description = DescriptionSetup {
        notifications: cpb_application_protocols_sys::cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        longest_notification: 0,
        ..everything().description.unwrap_or(DescriptionSetup {
            answers: true,
            longest_response: LAMP_LENGTH,
            notifications: cpb_application_protocols_sys::cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
            longest_notification: 0,
        })
    };
    let lamp = Definition { longest_request: LAMP_LENGTH, ..lamp() };
    Setup {
        description: Some(description),
        receipt: with_receipts.then_some(true),
        kind: Some(DeviceKind { appearance: DESK_LIGHT, os_name: Some(OS_NAME), os_version: Some(OS_VERSION) }),
        definitions: if with_receipts { vec![lamp, files()] } else { vec![lamp] },
        ..everything()
    }
}

/// Brings a member to the session with `boot_count`.
fn reach_boot_count(stand: &mut Stand, party: usize, boot_count: u32) -> Result<(), Failure> {
    while stand.state(party)?.boot_count < boot_count {
        stand.new_session(party)?;
    }
    let reached = stand.state(party)?.boot_count;
    stand.check(&[], "A", "the device is in the session of the examples", &reached.to_string(), reached == boot_count)
}

/// Sends the bytes of an example to the library and compares the whole message that comes back.
fn is_answered(stand: &mut Stand, row: &str, protocol: u16, request: &str, response: &str) -> Result<(), Failure> {
    let (request, response) = (from_hex(request)?, from_hex(response)?);
    stand.plain_bytes(ASKER, ANSWERER, protocol, &request)?;
    let taken: Vec<Vec<u8>> = stand.plain_taken(ASKER)?.iter().map(Taken::bytes).collect();
    let observed: Vec<String> = taken.iter().map(|bytes| hex(bytes)).collect();
    stand.check(&[row], "A", &format!("the response is {}", hex(&response)), &observed.join("; "), taken == [response])
}

/// The answers to the requests of A.1, A.2 and A.4.
///
/// Requirement: E-001
/// Requirement: E-002
/// Requirement: E-004
/// Requirement: S-001
/// Requirement: P-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_answers_as_the_examples_do() -> Result<(), Failure> {
    let test = test_name!("the_library_answers_as_the_examples_do");
    let mut stand = Stand::plain_asker(test, SEED, device_of_the_examples(false))?;
    reach_boot_count(&mut stand, ANSWERER, ANSWERER_BOOT_COUNT)?;
    reach_boot_count(&mut stand, ASKER, ASKER_BOOT_COUNT)?;
    is_answered(&mut stand, "E-001", ECHO, ECHO_REQUEST, ECHO_RESPONSE)?;
    is_answered(&mut stand, "E-002", DEVICE_DESCRIPTION, DESCRIPTION_REQUEST, DESCRIPTION_RESPONSE)?;
    stand.plain_bytes(ASKER, ANSWERER, LAMP, &from_hex(LAMP_REQUEST)?)?;
    for request in stand.requests(ANSWERER)? {
        let status = stand.refuse(ANSWERER, &request, code::BUSY, Some("no room"))?;
        stand.sent("cpb_protocols_send_error", status)?;
    }
    stand.settle()?;
    let taken: Vec<Vec<u8>> = stand.plain_taken(ASKER)?.iter().map(Taken::bytes).collect();
    let observed: Vec<String> = taken.iter().map(|bytes| hex(bytes)).collect();
    stand.check(
        &["E-004"],
        "A.4",
        &format!("the error is {ERROR}"),
        &observed.join("; "),
        taken == [from_hex(ERROR)?],
    )?;
    stand.finish()
}

/// The receipt of A.3: the transfer 5 of the session 7 under the group state 12, which arrived whole.
///
/// Requirement: E-003
/// Requirement: L-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_gives_the_receipt_of_the_example() -> Result<(), Failure> {
    let test = test_name!("the_library_gives_the_receipt_of_the_example");
    let mut stand = Stand::plain_asker(test, SEED, device_of_the_examples(true))?;
    while stand.state(ASKER)?.group_state_number < GROUP_STATE_NUMBER {
        stand.next_group_state(&[cpb_conformance::manage::Change::GroupName(b"group of the examples")])?;
    }
    reach_boot_count(&mut stand, ANSWERER, ANSWERER_BOOT_COUNT)?;
    reach_boot_count(&mut stand, ASKER, ASKER_BOOT_COUNT)?;
    while stand.plain_payloads((ASKER, ANSWERER), FILES, 1, &[b"file".to_vec()])? < TRANSFER_NUMBER {}
    stand.settle()?;
    is_answered(&mut stand, "E-003", TRANSFER_RECEIPT, RECEIPT_REQUEST, RECEIPT_RESPONSE)?;
    stand.finish()
}

/// Goes on with the exchange of an example in a later session, compares the request on the bus, and gives
/// the outcome of its answer.
fn outcome_of(stand: &mut Stand, protocol: u16, request: &str, response: &str) -> Result<Option<Ended>, Failure> {
    let request = from_hex(request)?;
    let (status, exchange) = stand.resume(ASKER, ANSWERER, protocol, &request)?;
    stand.settle()?;
    let taken: Vec<Vec<u8>> = stand.plain_taken(ANSWERER)?.iter().map(Taken::bytes).collect();
    let observed: Vec<String> = taken.iter().map(|bytes| hex(bytes)).collect();
    stand.check(
        &["S-005", "P-012"],
        "3.3, 3.5, A",
        "a copy sent in a later session has the bytes of the first copy",
        &format!("{status:?}: {}", observed.join("; ")),
        status == OK && taken == [request],
    )?;
    stand.plain_bytes(ANSWERER, ASKER, protocol, &from_hex(response)?)?;
    stand.outcome(ASKER, exchange)
}

/// The outcomes of the answers of Appendix A, each to its request sent again after the session it was made in.
///
/// Requirement: E-001
/// Requirement: E-002
/// Requirement: E-003
/// Requirement: E-004
/// Requirement: S-005
/// Requirement: P-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_library_takes_the_answers_of_the_examples() -> Result<(), Failure> {
    let test = test_name!("the_library_takes_the_answers_of_the_examples");
    let mut stand = Stand::plain_answerer(test, SEED, everything())?;
    reach_boot_count(&mut stand, ASKER, ASKER_BOOT_COUNT.saturating_add(1))?;
    let ended = outcome_of(&mut stand, ECHO, ECHO_REQUEST, ECHO_RESPONSE)?;
    let held = ended.as_ref().is_some_and(|ended| ended.outcome == cpb_exchange_outcome::CPB_EXCHANGE_OUTCOME_ECHO);
    stand.check(&["E-001"], "A.1", "the data came back", &told_outcome(ended.as_ref()), held)?;

    let ended = outcome_of(&mut stand, DEVICE_DESCRIPTION, DESCRIPTION_REQUEST, DESCRIPTION_RESPONSE)?;
    let held = ended.as_ref().is_some_and(|ended| {
        let description = &ended.description;
        ended.outcome == cpb_exchange_outcome::CPB_EXCHANGE_OUTCOME_DESCRIPTION
            && description.manufacturer == b"Example"
            && description.model == b"Lamp 2"
            && description.software_version.is_empty()
            && description.entries
                == [
                    Entry::new(ECHO, 1, ""),
                    Entry::new(DEVICE_DESCRIPTION, 1, ""),
                    Entry::new(LAMP, LAMP_LENGTH, LAMP_NAME),
                ]
            && description.appearance == DESK_LIGHT
            && description.os_name == OS_NAME.as_bytes()
            && description.os_version == OS_VERSION.as_bytes()
    });
    stand.check(&["E-002"], "A.2", "the description of the example", &told_outcome(ended.as_ref()), held)?;

    let ended = outcome_of(&mut stand, TRANSFER_RECEIPT, RECEIPT_REQUEST, RECEIPT_RESPONSE)?;
    let held = ended.as_ref().is_some_and(|ended| {
        ended.outcome == cpb_exchange_outcome::CPB_EXCHANGE_OUTCOME_RECEIPT
            && ended.receipt == cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_COMPLETE
    });
    stand.check(&["E-003"], "A.3", "the receipt is complete", &told_outcome(ended.as_ref()), held)?;

    let ended = outcome_of(&mut stand, LAMP, LAMP_REQUEST, ERROR)?;
    let held = ended.as_ref().is_some_and(|ended| {
        ended.outcome == cpb_exchange_outcome::CPB_EXCHANGE_OUTCOME_ERROR
            && ended.error_code == code::BUSY
            && ended.execution == cpb_request_execution::CPB_REQUEST_EXECUTION_NOT_EXECUTED
            && ended.diagnostic.is_empty()
    });
    stand.check(&["E-004"], "A.4", "the error busy, not executed", &told_outcome(ended.as_ref()), held)?;
    stand.finish()
}
