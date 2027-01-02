// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member with the library that sends membership requests (membership-request.md 3, 4.4, 5.1), and the two sides of
//! the library together.

use cpb_application_protocols_sys::{
    cpb_code_state, cpb_exchange_outcome, cpb_protocols_status, cpb_request_execution,
};
use cpb_application_protocols_tests::membership::{
    MEMBERSHIP_REQUEST, MembershipBody, is_short_code, numbers_close_to_those_left_out, numbers_that_are_no_codes,
    operation, read_state, state,
};
use cpb_application_protocols_tests::membership_calls::read_code_state;
use cpb_application_protocols_tests::membership_scenes::{
    CodeKind, HOST, NewCode, OTHER, REQUESTER, Scene, as_host, as_requester, code_kinds, issued_code_packets,
    roomy_host, short_code_digits,
};
use cpb_application_protocols_tests::messages::{
    DEVICE_DESCRIPTION, Description, ExchangeId, Message, Request, code, description_request, hex,
};
use cpb_application_protocols_tests::protocols::{Ended, Setup};
use cpb_application_protocols_tests::scenes::{ended_with, told, told_outcome};
use cpb_application_protocols_tests::stand::{OK, everything};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_simulator::Participant;
use cpb_simulator::interface::EventDetail;
use cpb_sys::{cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4D52_5153;

type Status = cpb_protocols_status;
type Outcome = cpb_exchange_outcome;

/// A whole code of a new device, and digits where the cipher suite has short codes.
fn codes(scene: &mut Scene) -> Result<Vec<NewCode>, Failure> {
    code_kinds()?.into_iter().map(|kind| Ok(scene.device_with_code(kind)?.1)).collect()
}

/// Every request of the document.
fn every_request(scene: &mut Scene) -> Result<Vec<MembershipBody>, Failure> {
    let conveyed: Vec<MembershipBody> = codes(scene)?.iter().map(NewCode::conveyed).collect();
    let others = [MembershipBody::Issue, MembershipBody::State(ExchangeId::new(7, 60)), MembershipBody::Leave];
    Ok(conveyed.into_iter().chain(others).collect())
}

/// The one request that the host of another maker was sent.
fn the_request(scene: &mut Scene) -> Result<Request, Failure> {
    match scene.stand.plain_messages(HOST)?.as_slice() {
        [Message::Request(request)] => Ok(request.clone()),
        other => Err(Failure::from(format!("one request expected, not {}", told(other)))),
    }
}

/// The library sends each request with the bytes of the document and nothing after them, and takes as long a response as it
/// needs.
///
/// Requirement: MP-001
/// Requirement: MP-002
/// Requirement: MS-003
/// Requirement: MS-004
/// Requirement: MS-015
/// Requirement: MS-038
/// Requirement: ML-013
/// Requirement: ML-014
/// Requirement: ML-015
/// Requirement: ML-016
/// Requirement: ML-020
/// Requirement: ML-021
/// Requirement: ML-023
/// Requirement: ML-025
/// Requirement: ML-027
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_has_the_bytes_of_the_document() -> Result<(), Failure> {
    let test = test_name!("a_request_has_the_bytes_of_the_document");
    let mut scene = Scene::asking(test, SEED)?;
    for body in every_request(&mut scene)? {
        for _ in 0..2 {
            let exchange = scene.has_called(&body)?;
            scene.stand.settle()?;
            let request = the_request(&mut scene)?;
            let needed = if body == MembershipBody::Issue { issued_code_packets()? } else { 1 };
            scene.stand.check_membership(
                &["MP-002", "MS-003", "MS-004", "MS-015", "MS-038", "ML-020", "ML-021", "ML-023", "ML-025", "ML-027"],
                "3, 6.2",
                &format!("a new exchange with the body {} that takes {needed} data packets", hex(&body.write())),
                &format!("{} of {}, {}", hex(&request.body), request.exchange, request.max_response_length),
                request.body == body.write() && request.exchange == exchange && request.max_response_length >= needed,
            )?;
            scene.stand.stop_waiting(REQUESTER, exchange)?;
        }
    }
    scene.stand.finish()
}

/// The library sends every number that is a short code, however close it is to those the format leaves out, and its host opens
/// it.
///
/// Requirement: MS-004
/// Requirement: ML-015
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn every_short_code_is_sent() -> Result<(), Failure> {
    let test = test_name!("every_short_code_is_sent");
    let Some(digits) = short_code_digits()? else { return Ok(()) };
    let mut scene = Scene::both(test, SEED, roomy_host())?;
    for text in numbers_close_to_those_left_out(digits).iter().filter(|text| is_short_code(text)) {
        let (_, ended) = scene.calls_and_waits(&MembershipBody::short_code(text))?;
        scene.stand.check_membership(
            &["MS-004", "ML-015"],
            "3.1",
            &format!("the host takes the short code {text} from the library"),
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE),
        )?;
    }
    scene.stand.finish()
}

/// What the library does not send: a code to another device than the host, bytes that are no code of a new device, digits that
/// are none of the cipher suite, and the protocol with the functions of the form.
///
/// Requirement: MS-004
/// Requirement: MS-020
/// Requirement: ML-014
/// Requirement: ML-015
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn what_is_no_request_is_not_sent() -> Result<(), Failure> {
    let test = test_name!("what_is_no_request_is_not_sent");
    let mut scene = Scene::with(test, SEED, None, vec![Some(as_requester()?), Some(as_requester()?)])?;
    let digits = short_code_digits()?;
    let whole = match scene.device_with_code(CodeKind::Device)?.1 {
        NewCode::Whole(code) => code,
        NewCode::Digits(_) => return Err(Failure::from("a whole code was asked for")),
    };
    scene.asked = OTHER;
    for body in every_request(&mut scene)? {
        let (status, _) = scene.calls(&body)?;
        scene.stand.check_membership(
            &[],
            "1.3",
            "a group member that is not the host gets no membership request",
            &format!("{status:?} for {body:02x?}"),
            status == Status::CPB_PROTOCOLS_STATUS_NOT_HOST,
        )?;
    }
    scene.asked = HOST;
    let changed = |place: usize, value: u8| {
        let mut code = whole.clone();
        if let Some(byte) = code.get_mut(place) {
            *byte = value;
        }
        code
    };
    let cut = whole.get(..whole.len().saturating_sub(1)).unwrap_or_default().to_vec();
    for code in [Vec::new(), cut, [whole.clone(), vec![0]].concat(), changed(0, 2), changed(2, 0x0B), changed(6, 0)] {
        let (status, _) = scene.stand.send_device_code((REQUESTER, HOST), &code)?;
        scene.stand.check_membership(
            &["ML-014"],
            "3.1",
            "bytes that are no code of a new device are refused",
            &format!("{status:?} for {}", hex(&code)),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        )?;
    }
    let asked = digits.unwrap_or(8);
    let good = "3141592653589".get(..asked).unwrap_or_default().to_owned();
    let mut bad = vec![
        String::new(),
        good.get(1..).unwrap_or_default().to_owned(),
        format!("{good}0"),
        format!("{}a", good.get(1..).unwrap_or_default()),
        format!("/{}", good.get(1..).unwrap_or_default()),
    ];
    bad.extend(numbers_that_are_no_codes(digits));
    for text in bad {
        let (status, _) = scene.stand.send_short_code((REQUESTER, HOST), text.as_bytes())?;
        let refused = [Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT, Status::CPB_PROTOCOLS_STATUS_CORE_REFUSED];
        scene.stand.check_membership(
            &["MS-004", "ML-015"],
            "3.1",
            "anything but the digits of a short code of the cipher suite is refused",
            &format!("{status:?} for {text:?}"),
            // Without short codes either reason is a good one.
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT || (digits.is_none() && refused.contains(&status)),
        )?;
    }
    if digits.is_none() {
        let (status, _) = scene.stand.send_short_code((REQUESTER, HOST), good.as_bytes())?;
        let core = scene.stand.last_core_status(REQUESTER)?;
        scene.stand.check_membership(
            &["ML-015"],
            "3.1",
            "a cipher suite without short codes conveys none",
            &format!("{status:?}, {core:?}"),
            (status, core) == (Status::CPB_PROTOCOLS_STATUS_CORE_REFUSED, cpb_status::CPB_STATUS_NOT_IN_SUITE),
        )?;
    }
    let unknown = Status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL;
    let (request, _) = scene.stand.request(REQUESTER, HOST, MEMBERSHIP_REQUEST, 1, &[operation::LEAVE])?;
    let (notified, _) = scene.stand.notify(REQUESTER, HOST, MEMBERSHIP_REQUEST, &[operation::LEAVE])?;
    scene.stand.check_membership(
        &["MS-020"],
        "3.5",
        "the functions of the form do not send the protocol",
        &format!("{request:?}, {notified:?}"),
        (request, notified) == (unknown, unknown),
    )?;
    scene.stand.settle()?;
    let taken = scene.stand.plain_taken(HOST)?.len();
    scene.stand.check_membership(&[], "3", "nothing was sent", &format!("{taken} transfers"), taken == 0)?;
    scene.stand.finish()
}

/// What an answer to a request means to the requester.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Meaning {
    /// The body of the response is for the application.
    Given,
    /// It is an answer that the document does not know.
    NotUnderstood,
    /// The host refused, or could not execute, the request.
    Refused(cpb_request_execution),
}

/// Checks that an exchange ended as the answer means.
fn means(scene: &Scene, ended: Option<&Ended>, answer: &Message, meaning: &Meaning) -> Result<(), Failure> {
    let held = match (meaning, answer, ended) {
        (Meaning::Given, Message::Response { body, .. }, Some(ended)) => {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && &ended.response == body
        }
        (Meaning::NotUnderstood, _, ended) => ended_with(ended, Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD),
        (Meaning::Refused(execution), Message::Error { code, .. }, Some(ended)) => {
            ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR
                && (ended.error_code, ended.execution) == (*code, *execution)
        }
        _ => false,
    };
    let expected = format!("{} is {meaning:?}", told(std::slice::from_ref(answer)));
    scene.stand.check_membership(
        &["MS-006", "MS-017", "MS-019", "ML-022", "ML-026", "ML-028", "ML-031", "ML-032"],
        "3.1 to 3.5, 7",
        &expected,
        &told_outcome(ended),
        held,
    )
}

/// The library gives the application a response that follows the document and every error, and says of a response with other
/// bytes that it is not understood; the response to a question may have grown.
///
/// Requirement: MP-002
/// Requirement: MS-006
/// Requirement: MS-017
/// Requirement: MS-019
/// Requirement: ML-009
/// Requirement: ML-010
/// Requirement: ML-011
/// Requirement: ML-012
/// Requirement: ML-022
/// Requirement: ML-026
/// Requirement: ML-028
/// Requirement: ML-030
/// Requirement: ML-031
/// Requirement: ML-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_answer_means_what_the_document_says() -> Result<(), Failure> {
    let test = test_name!("an_answer_means_what_the_document_says");
    let mut scene = Scene::asking(test, SEED)?;
    let host = scene.stand.group.host.device;
    let (_, issued) = scene.stand.world.issue_bootstrapping_code(host, 600, None)?;
    let issued = issued.code;
    let cut = issued.get(..issued.len().saturating_sub(1)).unwrap_or_default().to_vec();
    for body in every_request(&mut scene)? {
        let mut answers: Vec<(Vec<u8>, Meaning)> = match &body {
            MembershipBody::Convey { .. } | MembershipBody::Leave => vec![
                (Vec::new(), Meaning::Given),
                (vec![0], Meaning::NotUnderstood),
                (vec![state::OPEN], Meaning::NotUnderstood),
            ],
            MembershipBody::Issue => vec![
                (issued.clone(), Meaning::Given),
                (Vec::new(), Meaning::NotUnderstood),
                (cut.clone(), Meaning::NotUnderstood),
                ([issued.clone(), vec![0]].concat(), Meaning::NotUnderstood),
            ],
            MembershipBody::State(_) => vec![
                (Vec::new(), Meaning::NotUnderstood),
                (vec![state::ADMITTED, 0, 1], Meaning::Given),
                (vec![state::NOT_ASSIGNED[1]], Meaning::Given),
            ],
        };
        if matches!(body, MembershipBody::State(_)) {
            answers.extend((state::OPEN..=state::UNKNOWN).map(|value| (vec![value], Meaning::Given)));
        }
        for (answer, meaning) in answers {
            let exchange = scene.has_called(&body)?;
            scene.stand.settle()?;
            the_request(&mut scene)?;
            let answer = Message::response(exchange, &answer);
            scene.stand.plain_message(HOST, REQUESTER, MEMBERSHIP_REQUEST, &answer)?;
            means(&scene, scene.stand.outcome(REQUESTER, exchange)?.as_ref(), &answer, &meaning)?;
        }
        let (no, possibly) = (
            cpb_request_execution::CPB_REQUEST_EXECUTION_NOT_EXECUTED,
            cpb_request_execution::CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED,
        );
        for (code, execution) in [
            (code::NOT_SUPPORTED, no),
            (code::NOT_ALLOWED, no),
            (code::MALFORMED_REQUEST, no),
            (code::BUSY, no),
            (code::EXECUTION_FAILED, possibly),
        ] {
            let exchange = scene.has_called(&body)?;
            scene.stand.settle()?;
            the_request(&mut scene)?;
            let answer = Message::error(exchange, code);
            scene.stand.plain_message(HOST, REQUESTER, MEMBERSHIP_REQUEST, &answer)?;
            let ended = scene.stand.outcome(REQUESTER, exchange)?;
            means(&scene, ended.as_ref(), &answer, &Meaning::Refused(execution))?;
        }
    }
    scene.stand.finish()
}

/// A state that the library does not know is read as `unknown`, the bytes after the state are skipped, and no byte is no state.
///
/// Requirement: MP-002
/// Requirement: MS-014
/// Requirement: ML-001
/// Requirement: ML-008
/// Requirement: ML-013
/// Requirement: ML-030
/// Requirement: ML-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_state_nobody_knows_is_read_as_unknown() -> Result<(), Failure> {
    let test = test_name!("a_state_nobody_knows_is_read_as_unknown");
    let scene = Scene::asking(test, SEED)?;
    for value in 0..=u8::MAX {
        for added in [&[][..], &[0], &[state::OPEN, u8::MAX]] {
            let body = [&[value], added].concat();
            let (status, read) = read_code_state(&body);
            scene.stand.check_membership(
                &["MP-002", "MS-014", "ML-001", "ML-008", "ML-030", "ML-031"],
                "3.3, 7",
                &format!("{} is read as the state {}", hex(&body), read_state(value)),
                &format!("{status:?}, {read:?}"),
                (status, read) == (OK, cpb_code_state(u32::from(read_state(value)))),
            )?;
        }
    }
    let (status, _) = read_code_state(&[]);
    let refused = status != OK;
    scene.stand.check_membership(&["ML-026"], "3.3", "no byte is no state", &format!("{status:?}"), refused)?;
    scene.stand.finish()
}

/// How an exchange that conveys a short code ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Response,
    Error,
    NotUnderstood,
    WaitsNoMore,
}

/// The library gives the digits of a short code to nobody but the host, sends them again only in a copy of the same request, and
/// erases them once the exchange has an outcome.
///
/// Requirement: MP-010
/// Requirement: MS-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_digits_are_gone_once_the_host_has_answered() -> Result<(), Failure> {
    let test = test_name!("the_digits_are_gone_once_the_host_has_answered");
    if short_code_digits()?.is_none() {
        return Ok(());
    }
    let erased = (["MP-010"].as_slice(), "4.4");
    for ending in [Ending::Response, Ending::Error, Ending::NotUnderstood, Ending::WaitsNoMore] {
        let mut scene = Scene::asking(test, SEED)?;
        let (_, shown) = scene.device_with_code(CodeKind::Short)?;
        let NewCode::Digits(digits) = &shown else { return Err(Failure::from("a short code has digits")) };
        let exchange = scene.has_called(&shown.conveyed())?;
        let (status, lent) = scene.stand.request_message(REQUESTER, exchange)?;
        let position = scene.stand.position(REQUESTER)?;
        let store = scene.stand.world.devices.get(position).ok_or("no such device")?.store.clone();
        let holds = |bytes: &[u8]| bytes.windows(digits.len()).any(|window| window == digits.as_bytes());
        let stored = store.records().any(|(_, record)| holds(&record.bytes));
        scene.stand.check_membership(
            erased.0,
            erased.1,
            "the digits are not lent to be stored, and no record of the device has them",
            &format!("{status:?}, {} bytes lent; in a record: {stored}", lent.len()),
            !holds(&lent) && !stored,
        )?;
        scene.stand.settle()?;
        let first = the_request(&mut scene)?;
        let (status, _) = scene.stand.repeat(REQUESTER, exchange)?;
        scene.stand.settle()?;
        let second = the_request(&mut scene)?;
        scene.stand.check_membership(
            &["MS-028"],
            "4.4",
            "another copy is the same request",
            &format!("{status:?}, {} and {}", first.exchange, second.exchange),
            status == OK && first == second && first.body == shown.conveyed().write(),
        )?;
        let answer = match ending {
            Ending::Response => Some(Message::response(exchange, &[])),
            Ending::Error => Some(Message::error(exchange, code::BUSY)),
            Ending::NotUnderstood => Some(Message::response(exchange, b"no such response")),
            Ending::WaitsNoMore => None,
        };
        if let Some(answer) = answer {
            scene.stand.plain_message(HOST, REQUESTER, MEMBERSHIP_REQUEST, &answer)?;
            let ended = scene.stand.outcome(REQUESTER, exchange)?;
            scene.stand.check_membership(&[], "4.4", "it has ended", &told_outcome(ended.as_ref()), ended.is_some())?;
        } else {
            let (status, ..) = scene.stand.stop_waiting(REQUESTER, exchange)?;
            scene.stand.check_membership(&[], "4.4", "it has ended", &format!("{status:?}"), status == OK)?;
        }
        let kept = scene.stand.protocols(REQUESTER)?.memory_holds(digits.as_bytes());
        scene.stand.check_membership(
            erased.0,
            erased.1,
            &format!("once the exchange ended with {ending:?} the library holds the digits no more"),
            &format!("its memory holds them: {kept}"),
            !kept,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A call that the library refuses leaves no digits in its memory either.
///
/// Requirement: MP-010
/// Requirement: ML-042
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_member_without_the_permission_asks_nothing() -> Result<(), Failure> {
    let test = test_name!("a_member_without_the_permission_asks_nothing");
    for suspended in [false, true] {
        let mut scene = Scene::asking(test, SEED)?;
        let requests = every_request(&mut scene)?;
        if suspended {
            scene.stand.suspend(REQUESTER, true)?;
        } else {
            scene.stand.permit(REQUESTER, HOST, false)?;
        }
        let expected =
            if suspended { Status::CPB_PROTOCOLS_STATUS_SUSPENDED } else { Status::CPB_PROTOCOLS_STATUS_NOT_PERMITTED };
        for body in &requests {
            let (status, _) = scene.calls(body)?;
            let kept = match body {
                MembershipBody::Convey { code, .. } => scene.stand.protocols(REQUESTER)?.memory_holds(code),
                _ => false,
            };
            scene.stand.check_membership(
                &["MP-010", "ML-042"],
                "1.3, 4.4, B",
                &format!("the group member can no longer send the request: {expected:?}, and its code is not kept"),
                &format!("{status:?} for {}; kept: {kept}", hex(&body.write())),
                status == expected && !kept,
            )?;
        }
        scene.stand.settle()?;
        let taken = scene.stand.plain_taken(HOST)?.len();
        scene.stand.check_membership(
            &["ML-042"],
            "B",
            "nothing was sent",
            &format!("{taken} transfers"),
            taken == 0,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// The host sends no membership request: it has no transfers to itself, and the other group members are not the host.
///
/// Requirement: MS-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_cannot_leave() -> Result<(), Failure> {
    let test = test_name!("the_host_cannot_leave");
    let mut setup = as_host(roomy_host());
    // A host that could take a response, so that the refusal is not for want of a place for it.
    for longest_response in [0, 1] {
        if let Some(membership) = &mut setup.membership {
            membership.longest_response = longest_response;
        }
        let mut scene = Scene::with(test, SEED, Some(setup.clone()), vec![None, None])?;
        for to in [HOST, REQUESTER] {
            let (status, _) = scene.stand.send_leave((HOST, to))?;
            scene.stand.settle()?;
            let taken = scene.stand.plain_taken(REQUESTER)?.len();
            let records = scene.stand.membership_host(HOST)?.records().len();
            scene.stand.check_membership(
                &["MS-031"],
                "5.1",
                "the library does not take the request and nobody is leaving",
                &format!("{status:?}; {taken} transfers, {records} records"),
                status != OK && taken == 0 && records == 0,
            )?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// The data packets that a device says it takes in this protocol (application-protocols.md 5).
fn longest_taken(scene: &mut Scene, number: u32, of: usize) -> Result<Option<u32>, Failure> {
    let body = description_request(&[MEMBERSHIP_REQUEST]);
    let request = scene.stand.plain_request(OTHER, of, number, 1, &body)?;
    scene.stand.plain_message(OTHER, of, DEVICE_DESCRIPTION, &Message::Request(request))?;
    Ok(scene.stand.plain_messages(OTHER)?.iter().find_map(|answer| match answer {
        Message::Response { body, .. } => {
            let entries = Description::read(body).ok()?.entries;
            entries.iter().find(|entry| entry.number == MEMBERSHIP_REQUEST).map(|entry| entry.max_transfer_length)
        }
        _ => None,
    }))
}

/// The receive limits with which the core of a member took the transfers of the protocol (api.md 6.2).
fn receive_limits(scene: &Scene, party: usize) -> Result<Vec<u64>, Failure> {
    let participant = Participant::Device(scene.stand.position(party)?);
    let events = scene.stand.world.events_since(participant, 0);
    Ok(events
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { numbers, .. } => match numbers.as_slice() {
                [_, limit, protocol] if *protocol == u64::from(MEMBERSHIP_REQUEST) => Some(*limit),
                _ => None,
            },
            _ => None,
        })
        .collect())
}

/// The host takes one data packet in the protocol, and a device that asks for codes as many as a code needs. The descriptions
/// of both say how long a request they take is.
///
/// Requirement: MS-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn each_side_takes_what_it_needs() -> Result<(), Failure> {
    let test = test_name!("each_side_takes_what_it_needs");
    let mut scene = Scene::both(test, SEED, roomy_host())?;
    scene.calls_and_waits(&MembershipBody::Issue)?;
    let (host, requester) = (receive_limits(&scene, HOST)?, receive_limits(&scene, REQUESTER)?);
    let packets = u64::from(issued_code_packets()?);
    scene.stand.check_membership(
        &["MS-038"],
        "6.2",
        &format!("the host takes one data packet and the requester {packets}"),
        &format!("{host:?} and {requester:?}"),
        (host.as_slice(), requester.as_slice()) == (&[1], &[packets]),
    )?;
    let (host, requester) = (longest_taken(&mut scene, 1, HOST)?, longest_taken(&mut scene, 2, REQUESTER)?);
    scene.stand.check_membership(
        &["MS-038"],
        "6.2; application-protocols.md 5.1",
        "the longest request that either takes has one data packet",
        &format!("{host:?} and {requester:?}"),
        (host, requester) == (Some(1), Some(1)),
    )?;
    scene.stand.finish()
}

/// Both sides with the library: each code brings its new device, and a response that was lost comes with another copy of the
/// request, which is executed once.
///
/// Requirement: MS-010
/// Requirement: MS-028
/// Requirement: ML-033
/// Requirement: ML-034
/// Requirement: ML-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_lost_response_comes_with_another_copy() -> Result<(), Failure> {
    let test = test_name!("a_lost_response_comes_with_another_copy");
    let lost = (["MS-010", "MS-028", "ML-033", "ML-034", "ML-040"].as_slice(), "3.3, 4.4, B");
    for kind in code_kinds()?.into_iter().map(Some).chain([None]) {
        let mut scene = Scene::both(test, SEED, roomy_host())?;
        let device = scene.new_device()?;
        let shown = kind.map(|kind| scene.shows(device, kind)).transpose()?;
        let body = shown.as_ref().map_or(MembershipBody::Issue, NewCode::conveyed);
        for asked in [body, MembershipBody::Leave] {
            let exchange = scene.has_called(&asked)?;
            let request = scene.stand.take_from(REQUESTER)?;
            scene.stand.deliver_in_order(HOST, &request)?;
            let response = scene.stand.take_from(HOST)?.len();
            scene.stand.settle()?;
            let early = scene.stand.outcome(REQUESTER, exchange)?;
            scene.stand.check_membership(
                &[],
                "B",
                "the response was sent and is lost",
                &format!("{response} packets; {}", told_outcome(early.as_ref())),
                response > 0 && early.is_none(),
            )?;
            if asked != MembershipBody::Leave {
                // The requester asks what has become of the code before it has the response.
                let (_, answer) = scene.calls_and_waits(&MembershipBody::State(exchange))?;
                let state = answer.map(|ended| ended.response);
                let open = state.as_deref() == Some(&[state::OPEN]);
                scene.stand.check_membership(lost.0, lost.1, "the code is open", &format!("{state:02x?}"), open)?;
            }
            scene.stand.sends_again(exchange)?;
            scene.stand.settle()?;
            let ended = scene.stand.outcome(REQUESTER, exchange)?;
            let answered = ended_with(ended.as_ref(), Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE);
            scene.stand.check_membership(
                lost.0,
                lost.1,
                "another copy brings the response",
                &told_outcome(ended.as_ref()),
                answered,
            )?;
            if asked == MembershipBody::Issue {
                let code = NewCode::Whole(ended.map(|ended| ended.response).unwrap_or_default());
                scene.opens(lost, device, &code, true)?;
            } else if let (Some(shown), true) = (&shown, asked != MembershipBody::Leave) {
                scene.opens(lost, device, shown, true)?;
            }
        }
        let records = scene.stand.membership_host(HOST)?.records().len();
        scene.stand.check_membership(
            lost.0,
            lost.1,
            "the device is leaving",
            &format!("{records} records"),
            records == 1,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A requester that lost the issued code for good asks for another, which closes the lost one.
///
/// Requirement: MS-023
/// Requirement: ML-007
/// Requirement: ML-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_lost_code_is_closed_by_the_next() -> Result<(), Failure> {
    let test = test_name!("a_lost_code_is_closed_by_the_next");
    let mut scene = Scene::both(test, SEED, roomy_host())?;
    let (first, lost) = scene.calls_and_waits(&MembershipBody::Issue)?;
    let (_, next) = scene.calls_and_waits(&MembershipBody::Issue)?;
    let code_in = |ended: Option<Ended>| NewCode::Whole(ended.map(|ended| ended.response).unwrap_or_default());
    let (lost, next) = (code_in(lost), code_in(next));
    let (_, answer) = scene.calls_and_waits(&MembershipBody::State(first))?;
    let state = answer.map(|ended| ended.response).unwrap_or_default();
    let closed = state == [state::REVOKED] || state == [state::UNKNOWN];
    let rows = (["MS-023", "ML-007", "ML-034"].as_slice(), "3.2, 4.2, B");
    scene.stand.check_membership(rows.0, rows.1, "the lost code is closed", &hex(&state), closed)?;
    let (one, two) = (scene.new_device()?, scene.new_device()?);
    scene.opens(rows, one, &lost, false)?;
    scene.opens(rows, two, &next, true)?;
    scene.stand.finish()
}

/// A device that does not define the protocol has no function of it, and answers nothing in it.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_without_the_protocol_takes_no_part() -> Result<(), Failure> {
    let test = test_name!("a_device_without_the_protocol_takes_no_part");
    let setup = Setup { receipt: None, ..everything() };
    let mut scene = Scene::with(test, SEED, None, vec![Some(setup), None])?;
    for body in every_request(&mut scene)? {
        let (status, _) = scene.calls(&body)?;
        scene.stand.check_membership(
            &[],
            "1",
            "a device that did not define the protocol does not send it",
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL,
        )?;
        let request = scene.stand.plain_request(OTHER, REQUESTER, 1, 1, &body.write())?;
        scene.stand.plain_message(OTHER, REQUESTER, MEMBERSHIP_REQUEST, &Message::Request(request))?;
        let answers = scene.stand.plain_messages(OTHER)?;
        let silent = answers.is_empty();
        scene.stand.check_membership(&[], "1", "and answers nothing in it", &told(&answers), silent)?;
    }
    scene.stand.finish()
}
