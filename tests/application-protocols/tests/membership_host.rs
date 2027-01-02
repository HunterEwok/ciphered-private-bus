// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host of Membership Request in the library takes from its application, and what it refuses
//! (`include/cpb_application_protocols.h`).

use cpb_application_protocols_sys::{
    CPB_MAX_MEMBERSHIP_RECORD_LENGTH, cpb_membership_host_config, cpb_protocols_status,
};
use cpb_application_protocols_tests::membership::MembershipBody;
use cpb_application_protocols_tests::membership_calls::{Given, MembershipHost, Storing, config_of};
use cpb_application_protocols_tests::membership_scenes::{HOST, OTHER, REQUESTER, Scene, as_host, roomy_host};
use cpb_application_protocols_tests::messages::{Message, code};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, HostSetup, Offered};
use cpb_application_protocols_tests::scenes::{code_of, lamp_body, told};
use cpb_application_protocols_tests::stand::{LAMP, OK};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x4D48_4F53;
/// The most bytes that the mark of a wiped host takes.
const LONGEST_MARK: usize = 64;

type Status = cpb_protocols_status;

/// A host above no core, for the calls that use none.
fn alone(setup: HostSetup) -> Result<MembershipHost, Failure> {
    MembershipHost::make(std::ptr::null_mut(), setup).map_err(|status| Failure::from(format!("no host: {status:?}")))
}

/// Checks the status of a call of the library.
fn gives(scene: &Scene, call: &str, status: Status, expected: Status) -> Result<(), Failure> {
    let expected_text = format!("{call}: {expected:?}");
    scene.stand.check_membership(&[], "interface", &expected_text, &format!("{status:?}"), status == expected)
}

/// The longest record of a host that kept in it who brought a code.
const LONGEST_EARLIER_RECORD: usize = 140;

/// The records of two group members that are leaving.
fn two_records(scene: &mut Scene) -> Result<Vec<Given>, Failure> {
    scene.is_taken((&["MS-017"], "3.4"), OTHER, &MembershipBody::Leave)?;
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
    let records: Vec<Given> = scene.stand.membership_host(HOST)?.records().into_iter().collect();
    let observed = format!("{} records", records.len());
    scene.stand.check_membership(&["MP-012"], "5.2", "two records", &observed, records.len() == 2)?;
    Ok(records)
}

/// A configuration of another structure or without a time for the codes, and memory that does not fit, are refused.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_that_cannot_be_is_refused() -> Result<(), Failure> {
    let scene = Scene::plain(test_name!("a_host_that_cannot_be_is_refused"), SEED, roomy_host())?;
    let good = config_of(roomy_host());
    let smaller = cpb_membership_host_config { struct_size: good.struct_size.saturating_sub(1), ..good };
    let timeless = cpb_membership_host_config { code_seconds: 0, ..good };
    let invalid = Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    let cases = [
        ("a whole configuration", good, Offered::Fit, OK),
        ("more memory than it needs", good, Offered::TwiceAsLarge, OK),
        ("a smaller structure", smaller, Offered::Fit, invalid),
        ("codes that are open for no time", timeless, Offered::Fit, invalid),
        ("a byte too few", good, Offered::OneByteShort, Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL),
        ("memory off its alignment", good, Offered::OffItsAlignment, Status::CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY),
    ];
    for (what, config, offered, expected) in cases {
        let status = MembershipHost::make_with(std::ptr::null_mut(), &config, offered).err().unwrap_or(OK);
        gives(&scene, what, status, expected)?;
    }
    scene.stand.finish()
}

/// A host takes back the records that it gave out, each once, no more than it has places for, and nothing else.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_takes_back_only_its_records() -> Result<(), Failure> {
    let test = test_name!("a_host_takes_back_only_its_records");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let records = two_records(&mut scene)?;
    let [(first, one), (second, other)] = records.as_slice() else {
        return Err(Failure::from("two records expected"));
    };
    let invalid = Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    let host = alone(roomy_host())?;
    for (_, record) in &records {
        let cut = record.len().saturating_sub(1);
        let wrong = [
            ("no bytes", Vec::new()),
            ("a byte too few", record.get(..cut).unwrap_or_default().to_vec()),
            ("a byte too many", [record.as_slice(), &[0]].concat()),
            ("all zero", vec![0; record.len()]),
            ("all ones", vec![u8::MAX; record.len()]),
            ("longer than any record", vec![0; CPB_MAX_MEMBERSHIP_RECORD_LENGTH as usize + 1]),
        ];
        for (what, bytes) in wrong {
            gives(&scene, what, host.load_record(first, &bytes)?, invalid)?;
        }
        // Nor one as long as a record that says who brought a code, whatever follows.
        for length in record.len().saturating_add(1)..=LONGEST_EARLIER_RECORD {
            let mut bytes = record.clone();
            bytes.resize(length, 1);
            gives(&scene, &format!("a record of {length} bytes"), host.load_record(first, &bytes)?, invalid)?;
        }
    }
    gives(&scene, "the first record", host.load_record(first, one)?, OK)?;
    gives(&scene, "the same record again", host.load_record(first, one)?, invalid)?;
    gives(&scene, "another record of the same group member", host.load_record(first, other)?, invalid)?;
    gives(&scene, "the record of another group member", host.load_record(second, other)?, OK)?;
    let small = alone(HostSetup { max_members: 1, ..roomy_host() })?;
    let no_room = Status::CPB_PROTOCOLS_STATUS_NO_ROOM;
    gives(&scene, "the first record of a small host", small.load_record(first, one)?, OK)?;
    gives(&scene, "a record for which it has no place", small.load_record(second, other)?, no_room)?;
    gives(&scene, "a permission for which it has no place", small.allow(second, true, true)?, no_room)?;
    gives(&scene, "a permission of a group member it holds", small.allow(first, true, true)?, OK)?;
    scene.stand.finish()
}

/// The host hears only of a record that it gave out, once for each.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_hears_only_of_records_it_gave_out() -> Result<(), Failure> {
    let test = test_name!("a_host_hears_only_of_records_it_gave_out");
    let invalid = Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let (member, other) = (scene.stand.reference(REQUESTER)?, scene.stand.reference(OTHER)?);
    for stored in [true, false] {
        let status = scene.stand.says_stored(HOST, &member, stored)?;
        gives(&scene, "before any record", status, invalid)?;
    }
    scene.stand.membership_host(HOST)?.set_storing(Storing::Waits);
    let request = scene.request_of(REQUESTER, &MembershipBody::Leave.write())?;
    let early = scene.sends(REQUESTER, &request)?;
    let status = scene.stand.says_stored(HOST, &other, true)?;
    gives(&scene, "the record of another group member", status, invalid)?;
    scene.stand.settle()?;
    let still = scene.stand.plain_messages(REQUESTER)?;
    scene.stand.check_membership(
        &["MP-012"],
        "5.2",
        "no response before the record of the device itself is stored",
        &format!("{}; {}", told(&early), told(&still)),
        early.is_empty() && still.is_empty(),
    )?;
    scene.stand.answer_records(HOST, true)?;
    scene.stand.settle()?;
    let answers = scene.stand.plain_messages(REQUESTER)?;
    scene.stand.check_membership(
        &["MS-017"],
        "3.4",
        "the response once it is stored",
        &told(&answers),
        answers == [Message::response(request.exchange, &[])],
    )?;
    for stored in [true, false] {
        let status = scene.stand.says_stored(HOST, &member, stored)?;
        gives(&scene, "a second time", status, invalid)?;
    }
    scene.stand.finish()
}

/// The host executes a request of its own protocol once; one that is answered and one of another protocol it does not hold.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_takes_only_requests_it_holds() -> Result<(), Failure> {
    let test = test_name!("a_host_takes_only_requests_it_holds");
    let not_held = Status::CPB_PROTOCOLS_STATUS_NOT_HELD;
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    scene.stand.membership_host(HOST)?.set_takes_requests(false);
    let lamp = scene.stand.plain_request(REQUESTER, HOST, 1, 1, &lamp_body(AT_MOST_ONCE, b"on"))?;
    scene.stand.asks(LAMP, &lamp)?;
    let (exchange, _) = scene.asks(OTHER, &MembershipBody::Leave)?;
    let requests = scene.stand.requests(HOST)?;
    let [of_another_protocol, leave] = requests.as_slice() else {
        return Err(Failure::from(format!("two requests expected, not {requests:02x?}")));
    };
    let status = scene.stand.host_takes(HOST, of_another_protocol)?;
    gives(&scene, "a request of another protocol", status, not_held)?;
    let status = scene.stand.host_takes(HOST, leave)?;
    gives(&scene, "a request of the protocol", status, OK)?;
    scene.stand.settle()?;
    let answers = scene.stand.plain_messages(OTHER)?;
    scene.stand.check_membership(
        &["MS-017"],
        "3.4",
        "one response",
        &told(&answers),
        answers == [Message::response(exchange, &[])],
    )?;
    let status = scene.stand.host_takes(HOST, leave)?;
    gives(&scene, "a request that is answered", status, not_held)?;
    scene.stand.settle()?;
    let (to_member, to_other) = (scene.stand.plain_messages(REQUESTER)?, scene.stand.plain_messages(OTHER)?);
    scene.stand.check_membership(
        &[],
        "interface",
        "the refused calls answer nobody",
        &format!("{}; {}", told(&to_member), told(&to_other)),
        to_member.is_empty() && to_other.is_empty(),
    )?;
    scene.stand.finish()
}

/// A wiped host holds nothing but the mark, and refuses every call. The records stay with the application.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_wiped_host_holds_nothing() -> Result<(), Failure> {
    let test = test_name!("a_wiped_host_holds_nothing");
    let wrong_state = Status::CPB_PROTOCOLS_STATUS_WRONG_STATE;
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let records = two_records(&mut scene)?;
    let (member, other) = (scene.stand.reference(REQUESTER)?, scene.stand.reference(OTHER)?);
    let host = scene.stand.membership_host(HOST)?;
    let (status, left) = host.wipe();
    scene.stand.check_membership(
        &[],
        "interface",
        "the memory is zero but for a mark",
        &format!("{status:?}, {left} bytes are not zero"),
        status == OK && left <= LONGEST_MARK,
    )?;
    let (again, _) = host.wipe();
    let record = records.first().map(|(_, record)| record.clone()).unwrap_or_default();
    let calls = [
        ("cpb_membership_host_wipe", again),
        ("cpb_membership_host_allow", host.allow(&member, true, true)?),
        ("cpb_membership_host_load_record", host.load_record(&member, &record)?),
        ("cpb_membership_host_record_stored", scene.stand.says_stored(HOST, &member, true)?),
        ("cpb_membership_host_keep_member", scene.stand.keep_member(HOST, &other)?),
    ];
    for (call, status) in calls {
        gives(&scene, call, status, wrong_state)?;
    }
    scene.stand.finish()
}

/// A host with a place for one group member holds what it has recorded and refuses the next, and has the place again once the
/// group owner has decided.
///
/// Requirement: MS-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_place_is_free_again_once_a_device_stays() -> Result<(), Failure> {
    let test = test_name!("a_place_is_free_again_once_a_device_stays");
    let small = as_host(HostSetup { max_members: 1, ..roomy_host() });
    let mut scene = Scene::with(test, SEED, Some(small), vec![None, None])?;
    let first = scene.stand.reference(REQUESTER)?;
    let leave = MembershipBody::Leave;
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &leave)?;
    let (_, answers) = scene.asks(OTHER, &leave)?;
    let refused = code_of(&answers) == Some(code::BUSY);
    scene.stand.check_membership(&[], "3.4", "the host is busy for the second", &told(&answers), refused)?;
    let status = scene.stand.keep_member(HOST, &first)?;
    gives(&scene, "the device stays", status, OK)?;
    scene.is_taken((&["MS-017", "MS-034"], "3.4, 5.2"), OTHER, &leave)?;
    scene.stand.finish()
}
