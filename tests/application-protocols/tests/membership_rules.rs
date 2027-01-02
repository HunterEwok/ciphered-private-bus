// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host refuses (membership-request.md 3, 3.5, 4): requests it does not know, bodies and codes it cannot read,
//! group members it does not allow, and a second undecided code.

use std::collections::HashSet;

use cpb_application_protocols_sys::cpb_protocols_limits;
use cpb_application_protocols_tests::membership::{
    MEMBERSHIP_REQUEST, MembershipBody, form, is_short_code, operation, state,
};
use cpb_application_protocols_tests::membership_scenes::{
    CODE_SECONDS, CodeKind, HOST, NewCode, OTHER, REQUESTER, Scene, as_host, as_requester, code_kinds, other_digits,
    roomy_host, short_code_digits,
};
use cpb_application_protocols_tests::messages::{ExchangeId, MAX_PAYLOAD_LENGTH, Message, code, packet_count, packets};
use cpb_application_protocols_tests::protocols::{HostSetup, Setup};
use cpb_application_protocols_tests::scenes::{code_of, silent_or, told};
use cpb_application_protocols_tests::stand::{OK, limits};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::group::step_ok;
use cpb_conformance::manage::{FormerHost, move_host};

/// The seed of every run in this file.
const SEED: u64 = 0x5255_4C45;
/// The places of the fields of a whole code of a new device (format 8.1) in the body of its request: after the operation
/// and the form come the version, the type and the length, and then the secret.
const CODE_VERSION: usize = 2;
const CODE_TYPE: usize = 4;
const CODE_LENGTH: usize = 8;
/// Bytes that a later version may have added to a body.
const ADDED: &[u8] = &[0, 1, 2, 3];

/// The digits of `text` as a request conveys them.
fn digits_of(text: &str) -> Vec<u8> {
    MembershipBody::short_code(text).write()
}

/// `digits` digits of which each follows the one before by `step`, where 0 follows 9 and 9 follows 0.
fn digits_in_order(first: u8, step: u8, digits: usize) -> String {
    (0..digits)
        .scan(first, |next, _| {
            let digit = *next;
            *next = digit.wrapping_add(step) % 10;
            Some(char::from(digit.wrapping_add(b'0')))
        })
        .collect()
}

/// The bodies of requests without an operation, and of a code without its form.
const LEFT_OUT: [&[u8]; 2] = [&[], &[operation::CONVEY_CODE]];

/// The bodies of requests that a host with `digits` cannot read by their shape: an exchange that is cut short, other numbers
/// of digits or other bytes than digits, and what nobody has assigned. Without short codes the form itself is not supported.
fn shapeless_bodies(digits: Option<usize>) -> Vec<(Vec<u8>, u16)> {
    let mut bodies = vec![
        (vec![operation::CODE_STATE], code::MALFORMED_REQUEST),
        (vec![operation::CODE_STATE, 0, 0, 0, 1, 0, 0, 0], code::MALFORMED_REQUEST),
    ];
    let asked = digits.unwrap_or(8);
    let error = if digits.is_some() { code::MALFORMED_REQUEST } else { code::NOT_SUPPORTED };
    let whole = digits_in_order(3, 3, asked);
    let mut others = vec![
        String::new(),
        digits_in_order(3, 3, 1),
        digits_in_order(3, 3, asked.saturating_sub(1)),
        digits_in_order(3, 3, asked.saturating_add(1)),
    ];
    for byte in ['/', ':', ' ', '-', '\0', 'a', '\u{7F}'] {
        others.push(format!("{}{byte}", whole.get(1..).unwrap_or_default()));
        others.push(format!("{byte}{}", whole.get(1..).unwrap_or_default()));
    }
    bodies.extend(others.iter().map(|text| (digits_of(text), error)));
    if digits.is_none() {
        bodies.push((digits_of(&whole), error));
    }
    for unknown in form::NOT_ASSIGNED {
        bodies.push((vec![operation::CONVEY_CODE, unknown], code::NOT_SUPPORTED));
        bodies.push(([&[operation::CONVEY_CODE, unknown], whole.as_bytes()].concat(), code::NOT_SUPPORTED));
    }
    for unknown in operation::NOT_ASSIGNED {
        bodies.push((vec![unknown], code::NOT_SUPPORTED));
        bodies.push((vec![unknown, form::DEVICE_CODE, 0], code::NOT_SUPPORTED));
    }
    bodies
}

/// Numbers with the digits of the cipher suite that are no short codes: equal digits, and the digits in order up from 1 and
/// down to 1.
fn numbers_that_are_no_codes(digits: Option<usize>) -> Vec<Vec<u8>> {
    let Some(digits) = digits else { return Vec::new() };
    let down_from = if digits == 8 { 8 } else { 1 };
    [(0, 0), (9, 0), (1, 1), (down_from, 9)]
        .map(|(first, step)| digits_of(&digits_in_order(first, step, digits)))
        .to_vec()
}

/// The body with a whole code of a new device, with a field changed that says what the code is: nobody can open it.
fn damaged_codes(whole: &[u8]) -> Vec<Vec<u8>> {
    let changed = [(CODE_VERSION, 0), (CODE_VERSION, 2), (CODE_TYPE, 0x0B), (CODE_TYPE, 0x0C), (CODE_LENGTH, 0)];
    let damaged = changed.iter().map(|(place, value)| {
        let mut body = whole.to_vec();
        if let Some(byte) = body.get_mut(*place) {
            *byte = *value;
        }
        body
    });
    damaged.collect()
}

/// The body with a whole code of a new device, cut short or made longer.
fn codes_of_other_lengths(whole: &[u8]) -> Vec<Vec<u8>> {
    let cut = |length: usize| whole.get(..length).unwrap_or_default().to_vec();
    vec![cut(whole.len().saturating_sub(1)), [whole, &[0]].concat(), cut(CODE_VERSION)]
}

/// The host answers a body that does not follow the document with its error and opens nothing: the code that was open
/// before stays open.
///
/// Requirement: MS-001
/// Requirement: MS-004
/// Requirement: MS-007
/// Requirement: MS-019
/// Requirement: ML-009
/// Requirement: ML-011
/// Requirement: ML-013
/// Requirement: ML-014
/// Requirement: ML-015
/// Requirement: ML-016
/// Requirement: ML-029
/// Requirement: ML-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn what_the_host_cannot_read_opens_nothing() -> Result<(), Failure> {
    let test = test_name!("what_the_host_cannot_read_opens_nothing");
    let digits = short_code_digits()?;
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let (device, shown) = scene.device_with_code(CodeKind::Device)?;
    let (_, another) = scene.device_with_code(CodeKind::Device)?;
    let open = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
    let rows = ["MS-001", "MS-004", "MS-007", "MS-019", "ML-009", "ML-011", "ML-015", "ML-016", "ML-029"];
    for (body, error) in shapeless_bodies(digits) {
        scene.is_refused((&rows, "3, 3.1, 3.5"), REQUESTER, &body, error)?;
    }
    let whole = another.conveyed().write();
    for body in [numbers_that_are_no_codes(digits), damaged_codes(&whole), codes_of_other_lengths(&whole)].concat() {
        let rows = ["MS-007", "ML-011", "ML-014", "ML-032"];
        scene.is_refused((&rows, "3.1, 3.5, 7"), REQUESTER, &body, code::MALFORMED_REQUEST)?;
    }
    scene.is_in_state((&["ML-001"], "3.3, 4.2"), REQUESTER, open, &[state::OPEN])?;
    scene.opens((&["MS-007"], "3.1"), device, &shown, true)?;
    scene.stand.finish()
}

/// Every number with as many digits as the cipher suite has is a short code but the three kinds the format leaves out.
///
/// Requirement: MS-004
/// Requirement: MS-007
/// Requirement: ML-015
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn numbers_close_to_those_left_out_are_codes() -> Result<(), Failure> {
    let test = test_name!("numbers_close_to_those_left_out_are_codes");
    let Some(digits) = short_code_digits()? else { return Ok(()) };
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let close = [
        format!("{}1", "0".repeat(digits.saturating_sub(1))),
        format!("1{}", "0".repeat(digits.saturating_sub(1))),
        digits_in_order(0, 1, digits),
        digits_in_order(9, 9, digits),
        digits_in_order(2, 1, digits),
        other_digits(&digits_in_order(1, 1, digits)),
    ];
    for text in close {
        let conveyed = MembershipBody::short_code(&text);
        if is_short_code(&text) {
            scene.is_taken((&["MS-004", "ML-015"], "3.1"), REQUESTER, &conveyed)?;
        } else {
            scene.is_refused((&["MS-007"], "3.1"), REQUESTER, &conveyed.write(), code::MALFORMED_REQUEST)?;
        }
    }
    scene.stand.finish()
}

/// The host executes no request for a code of a group member before its application has allowed it, each kind for itself;
/// the questions about codes and the word that it leaves need no permission.
///
/// Requirement: MP-004
/// Requirement: MS-021
/// Requirement: ML-010
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_application_says_who_may_bring_devices() -> Result<(), Failure> {
    let test = test_name!("the_application_says_who_may_bring_devices");
    let refused = (["MP-004", "ML-010"].as_slice(), "3.5, 4.1");
    for kind in code_kinds()? {
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, None])?;
        let requester = scene.stand.reference(REQUESTER)?;
        let (device, shown) = scene.device_with_code(kind)?;
        let conveyed = shown.conveyed();
        let issue = MembershipBody::Issue.write();
        // Nobody is allowed anything at first, and another group member is none of this one's business.
        let other = scene.stand.reference(OTHER)?;
        for said in [None, Some((other, (true, true))), Some((requester.clone(), (false, false)))] {
            if let Some((member, (convey, obtain))) = said {
                scene.stand.allow(HOST, &member, convey, obtain)?;
            }
            let never = scene.is_refused(refused, REQUESTER, &conveyed.write(), code::NOT_ALLOWED)?;
            scene.is_refused(refused, REQUESTER, &issue, code::NOT_ALLOWED)?;
            scene.is_in_state((&["MS-021"], "4.1"), REQUESTER, never, &[state::UNKNOWN])?;
        }
        scene.stand.allow(HOST, &requester, false, true)?;
        scene.is_refused(refused, REQUESTER, &conveyed.write(), code::NOT_ALLOWED)?;
        scene.is_issued(&["MS-008"], REQUESTER)?;
        scene.stand.allow(HOST, &requester, true, false)?;
        scene.is_refused(refused, REQUESTER, &issue, code::NOT_ALLOWED)?;
        let open = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &conveyed)?;
        // What the application withdraws closes no code, and the requester may still ask about it.
        scene.stand.allow(HOST, &requester, false, false)?;
        scene.is_refused(refused, REQUESTER, &issue, code::NOT_ALLOWED)?;
        scene.is_in_state((&["MS-021", "ML-001"], "3.3, 4.1"), REQUESTER, open, &[state::OPEN])?;
        scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
        scene.is_taken((&["MS-021"], "3.4, 4.1"), REQUESTER, &MembershipBody::Leave)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// After a restart of the host nobody may bring devices until the application says so again.
///
/// Requirement: MP-004
/// Requirement: ML-010
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_waits_for_the_word_of_its_application() -> Result<(), Failure> {
    let test = test_name!("the_host_waits_for_the_word_of_its_application");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let (_, shown) = scene.device_with_code(CodeKind::Device)?;
    scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
    scene.stand.forget_what_is_allowed(HOST)?;
    scene.stand.restart(HOST)?;
    let refused = (["MP-004", "ML-010"].as_slice(), "3.5, 4.1");
    scene.is_refused(refused, REQUESTER, &shown.conveyed().write(), code::NOT_ALLOWED)?;
    scene.is_refused(refused, REQUESTER, &MembershipBody::Issue.write(), code::NOT_ALLOWED)?;
    scene.allow_everybody()?;
    scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
    scene.stand.finish()
}

/// The host looks at the shape of a body before it looks at who sends it, and at who sends it and what it has undecided before
/// it reads the code: whatever the error, no code opens.
///
/// Requirement: MP-004
/// Requirement: MS-007
/// Requirement: MS-019
/// Requirement: MS-024
/// Requirement: ML-009
/// Requirement: ML-010
/// Requirement: ML-011
/// Requirement: ML-012
/// Requirement: MS-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn errors_come_in_one_order() -> Result<(), Failure> {
    let test = test_name!("errors_come_in_one_order");
    let digits = short_code_digits()?;
    let rows = ["MP-004", "MS-007", "MS-019", "MS-041", "ML-009", "ML-010", "ML-011"];
    for allowed in [false, true] {
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, None])?;
        if allowed {
            // The requester has a code that awaits the decision of the group owner.
            scene.allow_everybody()?;
            scene.brings(REQUESTER, CodeKind::Device)?;
        }
        let (device, shown) = scene.device_with_code(CodeKind::Device)?;
        for (body, error) in shapeless_bodies(digits) {
            scene.is_refused((&rows, "3.5, 4; application-protocols.md 3.6"), REQUESTER, &body, error)?;
        }
        let readable = if allowed { code::BUSY } else { code::NOT_ALLOWED };
        let whole = shown.conveyed().write();
        // A number that is no code is found out only when the code is opened.
        for body in numbers_that_are_no_codes(digits) {
            scene.is_refused((&rows, "3.5"), REQUESTER, &body, readable)?;
        }
        for body in codes_of_other_lengths(&whole) {
            scene.is_refused((&rows, "3.5"), REQUESTER, &body, code::MALFORMED_REQUEST)?;
        }
        let undecided = (["MP-004", "MS-024", "ML-010", "ML-012"].as_slice(), "3.5, 4");
        scene.is_refused(undecided, REQUESTER, &shown.conveyed().write(), readable)?;
        scene.is_refused(undecided, REQUESTER, &MembershipBody::Issue.write(), readable)?;
        scene.opens(undecided, device, &shown, false)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A code of a new device whose version, kind or length is another is malformed by its shape, whoever conveys it: one who may
/// not convey codes, and one who has a code that awaits a decision.
///
/// Requirement: MP-004
/// Requirement: MS-007
/// Requirement: ML-011
/// Requirement: ML-014
/// Requirement: MS-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_damaged_code_is_malformed_whoever_conveys_it() -> Result<(), Failure> {
    let test = test_name!("a_damaged_code_is_malformed_whoever_conveys_it");
    let malformed = (["MP-004", "MS-007", "ML-011", "ML-014"].as_slice(), "3.1, 3.5, 4; application-protocols.md 3.6");
    for allowed in [false, true] {
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, None])?;
        if allowed {
            scene.allow_everybody()?;
            scene.brings(REQUESTER, CodeKind::Device)?;
        }
        let (_, shown) = scene.device_with_code(CodeKind::Device)?;
        for body in damaged_codes(&shown.conveyed().write()) {
            scene.is_refused(malformed, REQUESTER, &body, code::MALFORMED_REQUEST)?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// An operation or a form of the code that is left out is as one that the host does not know, whoever asks.
///
/// Requirement: MS-019
/// Requirement: ML-009
/// Requirement: MS-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn what_is_left_out_is_not_supported() -> Result<(), Failure> {
    let test = test_name!("what_is_left_out_is_not_supported");
    for allowed in [false, true] {
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, None])?;
        if allowed {
            scene.allow_everybody()?;
        }
        for body in LEFT_OUT {
            scene.is_refused((&["MS-019", "ML-009"], "3.5"), REQUESTER, body, code::NOT_SUPPORTED)?;
            let request = scene.request_of(REQUESTER, body)?;
            let answers = [scene.sends(REQUESTER, &request)?, scene.sends(REQUESTER, &request)?].concat();
            let one = Message::error(request.exchange, code::NOT_SUPPORTED);
            scene.stand.check_membership(
                &["MS-028", "ML-034"],
                "3.5, 4.4; application-protocols.md 3.6",
                "a copy of a request that says too little gets the same answer",
                &told(&answers),
                answers == [one.clone(), one],
            )?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// A device that is not the host looks at no body: each gets `not_supported`.
///
/// Requirement: MS-002
/// Requirement: ML-009
/// Requirement: MS-042
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_that_is_not_the_host_reads_no_body() -> Result<(), Failure> {
    let test = test_name!("a_device_that_is_not_the_host_reads_no_body");
    for may_become_host in [false, true] {
        let other = if may_become_host { as_host(roomy_host()) } else { as_requester()? };
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, Some(other)])?;
        let (_, shown) = scene.device_with_code(CodeKind::Device)?;
        let whole = shown.conveyed().write();
        scene.asked = OTHER;
        let left_out = LEFT_OUT.map(<[u8]>::to_vec).to_vec();
        let shapeless = shapeless_bodies(short_code_digits()?).into_iter().map(|(body, _)| body).collect();
        for body in [shapeless, damaged_codes(&whole), codes_of_other_lengths(&whole), left_out].concat() {
            scene.is_refused((&["MS-002", "MS-042", "ML-009"], "3, 3.5"), REQUESTER, &body, code::NOT_SUPPORTED)?;
        }
        // What comes before the protocol is as on the host.
        let long = [MembershipBody::Leave.write(), vec![0; MAX_PAYLOAD_LENGTH]].concat();
        scene.is_refused(
            (&["MS-038"], "6.2; application-protocols.md 3.6"),
            REQUESTER,
            &long,
            code::REQUEST_TOO_LONG,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// The host skips the bytes that a later version added to the requests that may grow, and takes none after a code.
///
/// Requirement: MP-002
/// Requirement: ML-031
/// Requirement: ML-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_skips_added_fields() -> Result<(), Failure> {
    let test = test_name!("the_host_skips_added_fields");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let grown = |body: MembershipBody| [body.write(), ADDED.to_vec()].concat();
    let rows = ["MP-002", "ML-031"];
    let (exchange, answers) = scene.asks_in_bytes(REQUESTER, &grown(MembershipBody::Issue))?;
    let issued = matches!(answers.as_slice(), [Message::Response { body, .. }] if !body.is_empty());
    scene.stand.check_membership(&rows, "3, 7", "a longer request for a code gets one", &told(&answers), issued)?;
    let (question, answers) = scene.asks_in_bytes(REQUESTER, &grown(MembershipBody::State(exchange)))?;
    let open = [Message::response(question, &[state::OPEN])];
    scene.stand.check_membership(
        &rows,
        "3, 7",
        "a longer question gets the state",
        &told(&answers),
        answers == open,
    )?;
    let (leave, answers) = scene.asks_in_bytes(REQUESTER, &grown(MembershipBody::Leave))?;
    let taken = [Message::response(leave, &[])];
    scene.stand.check_membership(&rows, "3, 7", "a longer leave is taken", &told(&answers), answers == taken)?;
    let leaving = scene.stand.membership_host(HOST)?.records().len();
    scene.stand.check_membership(&rows, "3.4, 5.2", "it is recorded", &format!("{leaving} records"), leaving == 1)?;
    for kind in code_kinds()? {
        let (_, shown) = scene.device_with_code(kind)?;
        let (rows, body) = (["ML-032"].as_slice(), grown(shown.conveyed()));
        scene.is_refused((rows, "3.1, 7"), OTHER, &body, code::MALFORMED_REQUEST)?;
    }
    scene.stand.finish()
}

/// A device that is not the host answers every request with `not_supported`, whatever its body, and its application hears of
/// none; so does a former host, and the new one knows no code and no request to leave of before.
///
/// Requirement: MS-002
/// Requirement: MS-037
/// Requirement: ML-008
/// Requirement: ML-009
/// Requirement: ML-039
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn only_the_host_answers() -> Result<(), Failure> {
    let test = test_name!("only_the_host_answers");
    let refused = (["MS-002", "ML-009"].as_slice(), "3, 3.5");
    for may_become_host in [false, true] {
        let other = if may_become_host { as_host(roomy_host()) } else { as_requester()? };
        let mut scene = Scene::with(test, SEED, Some(as_host(roomy_host())), vec![None, Some(other)])?;
        scene.allow_everybody()?;
        let (device, shown) = scene.device_with_code(CodeKind::Device)?;
        let open = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
        let bodies = [
            shown.conveyed().write(),
            MembershipBody::Issue.write(),
            MembershipBody::State(open).write(),
            MembershipBody::Leave.write(),
            vec![operation::NOT_ASSIGNED[1]],
        ];
        scene.asked = OTHER;
        for body in &bodies {
            scene.is_refused(refused, REQUESTER, body, code::NOT_SUPPORTED)?;
        }
        if !may_become_host {
            let events = scene.stand.requests(OTHER)?;
            let told = format!("{} requests", events.len());
            scene.stand.check_membership(refused.0, "3", "its application hears of none", &told, events.is_empty())?;
            scene.stand.finish()?;
            continue;
        }
        let reference = scene.stand.reference(OTHER)?;
        let found = scene.stand.group.members.iter().find(|member| member.reference == reference).cloned();
        let new_host = found.ok_or("the group has no such member")?;
        move_host(&mut scene.stand.world, test, &mut scene.stand.group, &new_host, FormerHost::Stays)?;
        // The new group state gives the former host no permissions.
        scene.stand.permit(HOST, REQUESTER, true)?;
        scene.asked = HOST;
        for body in &bodies {
            scene.is_refused(refused, REQUESTER, body, code::NOT_SUPPORTED)?;
        }
        scene.asked = OTHER;
        let moved = (["MS-037", "ML-008", "ML-039"].as_slice(), "3.3, 5.2, B");
        scene.is_in_state(moved, REQUESTER, open, &[state::UNKNOWN])?;
        scene.opens(moved, device, &shown, false)?;
        let known = scene.stand.membership_host(OTHER)?;
        let (records, notices) = (known.records().len(), known.take_notices());
        scene.stand.check_membership(
            moved.0,
            moved.1,
            "the new host knows of no request to leave",
            &format!("{records} records, {notices:02x?}"),
            records == 0 && notices.is_empty(),
        )?;
        let requester = scene.stand.reference(REQUESTER)?;
        scene.stand.allow(OTHER, &requester, true, true)?;
        let again = scene.is_taken((&["ML-039"], "B"), REQUESTER, &shown.conveyed())?;
        scene.is_in_state((&["ML-001"], "3.3"), REQUESTER, again, &[state::OPEN])?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A new code of a requester takes the place of its open one, whichever kind each is of, also where the host has one place for
/// codes: the earlier is closed and its state is `revoked`.
///
/// Requirement: MS-022
/// Requirement: MS-023
/// Requirement: ML-007
/// Requirement: ML-017
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_later_code_takes_the_place_of_an_open_one() -> Result<(), Failure> {
    let test = test_name!("a_later_code_takes_the_place_of_an_open_one");
    let replaced = (["MS-022", "MS-023", "ML-007", "ML-017"].as_slice(), "3.3, 4.2");
    let kinds: Vec<Option<CodeKind>> = code_kinds()?.into_iter().map(Some).chain([None]).collect();
    for places in [1, roomy_host().max_bootstrapping_codes] {
        for earlier in &kinds {
            for later in &kinds {
                let host = HostSetup { max_bootstrapping_codes: places, ..roomy_host() };
                let mut scene = Scene::plain(test, SEED, host)?;
                let mut brought = Vec::new();
                for kind in [earlier, later] {
                    let device = scene.new_device()?;
                    brought.push(if let Some(kind) = kind {
                        let shown = scene.shows(device, *kind)?;
                        (device, scene.is_taken(replaced, REQUESTER, &shown.conveyed())?, shown)
                    } else {
                        let (exchange, issued) = scene.is_issued(replaced.0, REQUESTER)?;
                        (device, exchange, issued)
                    });
                }
                let [(first, closed, closed_code), (second, open, open_code)] = brought.as_slice() else {
                    return Err(Failure::from("two codes were brought"));
                };
                scene.is_in_state(replaced, REQUESTER, *closed, &[state::REVOKED, state::UNKNOWN])?;
                scene.is_in_state(replaced, REQUESTER, *open, &[state::OPEN])?;
                // The one with the closed code comes last: its attempts would count against an open short code.
                scene.opens(replaced, *second, open_code, true)?;
                scene.opens(replaced, *first, closed_code, false)?;
                scene.stand.finish()?;
            }
        }
    }
    Ok(())
}

/// Two codes of one member that come together: the host opens the later one, or answers that it is busy while the earlier one
/// is being closed; the code it says is open is the one that brings a device in.
///
/// Requirement: MS-023
/// Requirement: ML-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn codes_that_come_together_leave_one_open() -> Result<(), Failure> {
    let test = test_name!("codes_that_come_together_leave_one_open");
    let rows = (["MS-023", "ML-007"].as_slice(), "3.3, 4.2");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (_, first) = scene.device_with_code(kind)?;
        scene.is_taken(rows, REQUESTER, &first.conveyed())?;
        let (mut shown, mut requests) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            let (device, code) = scene.device_with_code(kind)?;
            requests.push(scene.request_of(REQUESTER, &code.conveyed().write())?);
            shown.push((device, code));
        }
        for request in &requests {
            let message = Message::Request(request.clone());
            let bytes = message.write();
            let (count, payloads) = (packet_count(bytes.len()), packets(&bytes));
            scene.stand.plain_payloads((REQUESTER, HOST), MEMBERSHIP_REQUEST, count, &payloads)?;
        }
        scene.stand.settle()?;
        let answers = scene.stand.plain_messages(REQUESTER)?;
        let mut taken = Vec::new();
        for request in &requests {
            let empty = Message::response(request.exchange, &[]);
            let busy = Message::error(request.exchange, code::BUSY);
            let of_it: Vec<Message> =
                answers.iter().filter(|answer| **answer == empty || **answer == busy).cloned().collect();
            let opened = of_it == [empty];
            scene.stand.check_membership(
                rows.0,
                rows.1,
                "each of the codes is taken, or the host is busy",
                &told(&of_it),
                opened || of_it == [busy],
            )?;
            taken.push(opened);
        }
        let last = taken.iter().rposition(|opened| *opened);
        scene.stand.check_membership(rows.0, rows.1, "one of them is taken", &told(&answers), last.is_some())?;
        for (index, request) in requests.iter().enumerate() {
            let states: &[u8] = match (taken.get(index), last == Some(index)) {
                (_, true) => &[state::OPEN],
                (Some(true), false) => &[state::REVOKED, state::UNKNOWN],
                _ => &[state::UNKNOWN],
            };
            scene.is_in_state((&["ML-007"], "3.3"), REQUESTER, request.exchange, states)?;
        }
        // The attempts of the others come last: they would count against an open short code.
        if let Some((device, code)) = last.and_then(|index| shown.get(index)) {
            scene.opens(rows, *device, code, true)?;
        }
        for (index, (device, code)) in shown.iter().enumerate() {
            if last != Some(index) {
                scene.opens(rows, *device, code, false)?;
            }
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// A requester that conveys the code it has open once more, as a person does who enters it again, has it open.
///
/// Requirement: MS-022
/// Requirement: MS-023
/// Requirement: ML-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_same_code_takes_its_own_place() -> Result<(), Failure> {
    let test = test_name!("the_same_code_takes_its_own_place");
    let replaced = (["MS-022", "MS-023", "ML-007"].as_slice(), "3.3, 4.2");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (device, shown) = scene.device_with_code(kind)?;
        let first = scene.is_taken(replaced, REQUESTER, &shown.conveyed())?;
        scene.passes(CODE_SECONDS / 2)?;
        let second = scene.is_taken(replaced, REQUESTER, &shown.conveyed())?;
        scene.is_in_state(replaced, REQUESTER, first, &[state::REVOKED, state::UNKNOWN])?;
        scene.passes(CODE_SECONDS / 2)?;
        scene.is_in_state((&["ML-001", "ML-019"], "3.3, 6.1"), REQUESTER, second, &[state::OPEN])?;
        scene.opens(replaced, device, &shown, true)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// While a code of a requester awaits the decision of the group owner, its next one gets `busy`, also after a restart of the
/// host; once it is decided, the next is taken. Another requester is not held up.
///
/// Requirement: MS-022
/// Requirement: MS-024
/// Requirement: MS-039
/// Requirement: ML-012
/// Requirement: ML-017
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_undecided_code_holds_up_the_next() -> Result<(), Failure> {
    let test = test_name!("an_undecided_code_holds_up_the_next");
    let undecided = (["MS-022", "MS-024", "ML-012", "ML-017"].as_slice(), "3.5, 4.2");
    for kind in code_kinds()? {
        for (restarts, admitted) in [(false, true), (false, false), (true, true), (true, false)] {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (exchange, waiting) = scene.brings(REQUESTER, kind)?;
            if restarts {
                scene.stand.restart(HOST)?;
            }
            let (device, shown) = scene.device_with_code(kind)?;
            scene.is_refused(undecided, REQUESTER, &shown.conveyed().write(), code::BUSY)?;
            scene.is_refused(undecided, REQUESTER, &MembershipBody::Issue.write(), code::BUSY)?;
            scene.is_in_state((&["MS-039", "ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
            scene.is_issued(&["MS-022"], OTHER)?;
            if admitted {
                scene.admits()?;
            } else {
                scene.refuses(waiting)?;
            }
            scene.is_taken(undecided, REQUESTER, &shown.conveyed())?;
            scene.opens(undecided, device, &shown, true)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A code that is open from elsewhere stays as it is, and who conveys it gets `busy`: one entered on the host, and one of
/// another group member.
///
/// Requirement: MS-025
/// Requirement: ML-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_code_open_from_elsewhere_stays() -> Result<(), Failure> {
    let test = test_name!("a_code_open_from_elsewhere_stays");
    let elsewhere = (["MS-025", "ML-012"].as_slice(), "3.5, 4.2");
    let kinds = code_kinds()?;
    for (kind, own_kind) in kinds.iter().flat_map(|kind| kinds.iter().map(|own_kind| (*kind, *own_kind))) {
        for entered_on_the_host in [true, false] {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (device, shown) = scene.device_with_code(kind)?;
            let mut conveyed = None;
            if entered_on_the_host {
                let host = scene.stand.group.host.device;
                let (call, _) = match &shown {
                    NewCode::Whole(code) => scene.stand.world.accept_bootstrapping_code(host, CODE_SECONDS, code)?,
                    NewCode::Digits(digits) => scene.stand.world.enter_short_code(host, CODE_SECONDS, digits)?,
                };
                step_ok(&scene.stand.world, test, "api.md 7.2, 7.3", call)?;
            } else {
                conveyed = Some(scene.is_taken((&["MS-006"], "3.1"), OTHER, &shown.conveyed())?);
            }
            let (_, own) = scene.device_with_code(own_kind)?;
            let own = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &own.conveyed())?;
            let refused = scene.is_refused(elsewhere, REQUESTER, &shown.conveyed().write(), code::BUSY)?;
            scene.is_in_state((&["ML-008"], "3.3"), REQUESTER, refused, &[state::UNKNOWN])?;
            // The request was not executed, so the code that the requester had open is open still. Only a host that keeps no
            // digits cannot tell its short code from another one, and closes it first (`cpb_membership_host_take_request`).
            let both_short = (kind, own_kind) == (CodeKind::Short, CodeKind::Short);
            let own_states = if both_short { [state::REVOKED, state::UNKNOWN].as_slice() } else { &[state::OPEN] };
            scene.is_in_state((&["ML-001", "ML-007"], "3.3, 4.2"), REQUESTER, own, own_states)?;
            if let Some(conveyed) = conveyed {
                scene.is_in_state(elsewhere, OTHER, conveyed, &[state::OPEN])?;
            }
            scene.opens(elsewhere, device, &shown, true)?;
            let origin = scene.origin_of(device)?.map(|(member, _)| member);
            let expected = if entered_on_the_host { None } else { Some(scene.stand.reference(OTHER)?) };
            scene.stand.check_membership(
                &["MP-007", "MP-009"],
                "4.3",
                "the one who conveyed the code in vain is not shown as the one who brought it",
                &format!("{origin:02x?}"),
                origin == expected,
            )?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A host without room for one more code or for one more admission request answers `busy`, and takes the next code once it has
/// room again.
///
/// Requirement: ML-012
/// Requirement: ML-018
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_without_room_is_busy() -> Result<(), Failure> {
    let test = test_name!("a_host_without_room_is_busy");
    let no_room = (["ML-012", "ML-018"].as_slice(), "3.5, 6.1");
    for kind in code_kinds()? {
        let host = HostSetup { max_bootstrapping_codes: 1, ..roomy_host() };
        let mut scene = Scene::plain(test, SEED, host)?;
        let (_, first) = scene.device_with_code(kind)?;
        let (_, second) = scene.device_with_code(kind)?;
        let open = scene.is_taken((&["MS-006"], "3.1"), OTHER, &first.conveyed())?;
        scene.is_refused(no_room, REQUESTER, &second.conveyed().write(), code::BUSY)?;
        scene.is_refused(no_room, REQUESTER, &MembershipBody::Issue.write(), code::BUSY)?;
        scene.is_in_state((&["ML-001"], "3.3"), OTHER, open, &[state::OPEN])?;
        scene.passes(CODE_SECONDS)?;
        scene.is_taken(no_room, REQUESTER, &second.conveyed())?;
        scene.stand.finish()?;

        // The host has room for one admission request, or is told so of a core with more.
        for (room, told) in [(1, None), (8, Some(1))] {
            let host = HostSetup { max_admission_requests: room, told_admission_requests: told, ..roomy_host() };
            let mut scene = Scene::plain(test, SEED, host)?;
            scene.brings(OTHER, kind)?;
            let (device, shown) = scene.device_with_code(kind)?;
            scene.is_refused(no_room, REQUESTER, &shown.conveyed().write(), code::BUSY)?;
            scene.is_refused(no_room, REQUESTER, &MembershipBody::Issue.write(), code::BUSY)?;
            scene.admits()?;
            scene.is_taken(no_room, REQUESTER, &shown.conveyed())?;
            scene.opens(no_room, device, &shown, true)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A host that is told of more room for admission requests than its core has opens the code, and the new device waits without an
/// answer until the group owner has decided on another: nothing of it is lost.
///
/// Requirement: MS-005
/// Requirement: MS-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_new_device_waits_for_room_in_the_core() -> Result<(), Failure> {
    let test = test_name!("a_new_device_waits_for_room_in_the_core");
    let waits = (["MS-005", "MS-026"].as_slice(), "3.1, 4.3, 6.1");
    for kind in code_kinds()? {
        let host = HostSetup { max_admission_requests: 1, told_admission_requests: Some(8), ..roomy_host() };
        let mut scene = Scene::plain(test, SEED, host)?;
        scene.brings(OTHER, kind)?;
        let (device, shown) = scene.device_with_code(kind)?;
        let exchange = scene.is_taken(waits, REQUESTER, &shown.conveyed())?;
        scene.opens(waits, device, &shown, false)?;
        scene.is_in_state((&["ML-001"], "3.3"), REQUESTER, exchange, &[state::OPEN])?;
        scene.admits()?;
        scene.opens(waits, device, &shown, true)?;
        scene.is_in_state((&["ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// An application that passes an event of the core to the protocols and to the host gets each request once.
///
/// Requirement: MS-028
/// Requirement: ML-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_event_passed_twice_is_taken_once() -> Result<(), Failure> {
    let test = test_name!("an_event_passed_twice_is_taken_once");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, HostSetup { passes_events_twice: true, ..roomy_host() })?;
        let (exchange, _) = scene.brings(REQUESTER, kind)?;
        scene.is_in_state((&["ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
        scene.admits()?;
        scene.is_in_state((&["ML-003"], "3.3"), REQUESTER, exchange, &[state::ADMITTED])?;
        scene.is_issued(&["ML-033"], REQUESTER)?;
        let (_, answers) = scene.asks(OTHER, &MembershipBody::Leave)?;
        let (requests, records) = (scene.stand.requests(HOST)?, scene.stand.membership_host(HOST)?.records().len());
        scene.stand.check_membership(
            &["MS-028", "ML-033"],
            "3.4, 4.4",
            "each request is executed and answered once",
            &format!("{}; {records} records; {requests:02x?}", told(&answers)),
            matches!(answers.as_slice(), [Message::Response { body, .. }] if body.is_empty())
                && requests.iter().map(|event| event.exchange).collect::<HashSet<_>>().len() == requests.len()
                && records == 2,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A host that is busy does not look at the body: a request that it has no place to keep gets `busy`, whatever it says.
///
/// Requirement: MS-019
/// Requirement: ML-012
/// Requirement: MS-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_without_a_place_reads_no_body() -> Result<(), Failure> {
    let bodies = [vec![operation::CONVEY_CODE], vec![operation::ISSUE_CODE], vec![operation::LEAVE], vec![0]];
    without_a_place(test_name!("a_host_without_a_place_reads_no_body"), &bodies)
}

/// As above, for a body without an operation.
///
/// Requirement: MS-019
/// Requirement: ML-012
/// Requirement: MS-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_empty_body_without_a_place_gets_busy() -> Result<(), Failure> {
    without_a_place(test_name!("an_empty_body_without_a_place_gets_busy"), &[Vec::new()])
}

/// A host whose one place is taken gets these bodies.
fn without_a_place(test: &str, bodies: &[Vec<u8>]) -> Result<(), Failure> {
    let setup =
        Setup { limits: cpb_protocols_limits { max_incoming_messages: 1, ..limits() }, ..as_host(roomy_host()) };
    let mut scene = Scene::with(test, SEED, Some(setup), vec![None, None])?;
    scene.allow_everybody()?;
    scene.stand.membership_host(HOST)?.set_takes_requests(false);
    let (_, answers) = scene.asks(OTHER, &MembershipBody::Issue)?;
    let waits = answers.is_empty();
    scene.stand.check_membership(&[], "3.2", "the first request waits for the application", &told(&answers), waits)?;
    for body in bodies {
        let busy = (["MS-019", "MS-040", "ML-012"].as_slice(), "3.5; application-protocols.md 3.6");
        scene.is_refused(busy, REQUESTER, body, code::BUSY)?;
    }
    let requests = scene.stand.requests(HOST)?;
    let [request] = requests.as_slice() else {
        return Err(Failure::from(format!("one request expected, not {requests:02x?}")));
    };
    let status = scene.stand.host_takes(HOST, request)?;
    scene.stand.settle()?;
    let answers = scene.stand.plain_messages(OTHER)?;
    scene.stand.check_membership(
        &["MS-008"],
        "3.2",
        "the request that waited is executed",
        &format!("{status:?}; {}", told(&answers)),
        status == OK && matches!(answers.as_slice(), [Message::Response { body, .. }] if !body.is_empty()),
    )?;
    scene.stand.finish()
}

/// A host that suspends a group member, or takes a group state without it, closes its open code.
///
/// Requirement: MP-005
/// Requirement: ML-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_member_that_may_not_ask_has_no_code_open() -> Result<(), Failure> {
    let test = test_name!("a_member_that_may_not_ask_has_no_code_open");
    for kind in code_kinds()? {
        for removed in [false, true] {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (device, shown) = scene.device_with_code(kind)?;
            let exchange = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
            if removed {
                scene.removes(REQUESTER)?;
            } else {
                scene.stand.suspend(REQUESTER, true)?;
            }
            let bootstrapped = scene.bootstraps(device, &shown)?;
            scene.stand.check_membership_recommended(
                &["MP-005"],
                "4.2",
                "the code of a group member that was suspended or removed brings no device",
                &format!("removed: {removed}; the new device was bootstrapped: {bootstrapped}"),
                !bootstrapped,
            )?;
            if !removed && !bootstrapped {
                scene.stand.suspend(REQUESTER, false)?;
                let closed = [state::REVOKED, state::UNKNOWN];
                scene.is_in_state((&["ML-007"], "3.3, 4.2"), REQUESTER, exchange, &closed)?;
            }
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A request of more than one data packet gets `request_too_long`, and a notification gets nothing.
///
/// Requirement: MS-020
/// Requirement: MS-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_takes_one_packet_and_no_notification() -> Result<(), Failure> {
    let test = test_name!("the_host_takes_one_packet_and_no_notification");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let long = [MembershipBody::Leave.write(), vec![0; MAX_PAYLOAD_LENGTH]].concat();
    scene.is_refused((&["MS-038"], "6.2"), REQUESTER, &long, code::REQUEST_TOO_LONG)?;
    let boot_count = scene.stand.state(REQUESTER)?.boot_count;
    for (number, body) in (1000..).zip([Vec::new(), MembershipBody::Issue.write(), MembershipBody::Leave.write()]) {
        let notification = Message::Notification { exchange: ExchangeId::new(boot_count, number), body };
        scene.stand.plain_message(REQUESTER, HOST, MEMBERSHIP_REQUEST, &notification)?;
    }
    let answers = scene.stand.plain_messages(REQUESTER)?;
    let (given, records) =
        (scene.stand.requests(HOST)?.len(), scene.stand.membership_host(HOST)?.records_given().len());
    scene.stand.check_membership(
        &["MS-020"],
        "3.5",
        "a notification of the protocol has no effect and no answer",
        &format!("{given} requests, {records} records; {}", told(&answers)),
        given == 0 && records == 0 && answers.is_empty(),
    )?;
    scene.stand.finish()
}

/// The host executes a request for a code once, however many copies of it come: a later copy neither opens the code again nor
/// closes the one that came after it, and after a restart of the host it opens nothing.
///
/// Requirement: MS-028
/// Requirement: ML-033
/// Requirement: ML-034
/// Requirement: ML-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_copy_opens_no_code_again() -> Result<(), Failure> {
    let test = test_name!("a_copy_opens_no_code_again");
    let once = (["MS-028", "ML-033", "ML-034"].as_slice(), "3.1, 4.4, B");
    for kind in code_kinds()?.into_iter().map(Some).chain([None]) {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let device = scene.new_device()?;
        let shown = kind.map(|kind| scene.shows(device, kind)).transpose()?;
        let body = shown.as_ref().map_or(MembershipBody::Issue, NewCode::conveyed);
        let request = scene.request_of(REQUESTER, &body.write())?;
        let first = scene.sends(REQUESTER, &request)?;
        let again = scene.sends(REQUESTER, &request)?;
        let not_kept = [code::RESPONSE_NOT_KEPT];
        scene.stand.check_membership(
            once.0,
            once.1,
            "a copy gets the same response, or the word that the host has not kept it",
            &format!("{}; {}", told(&first), told(&again)),
            first.len() == 1 && code_of(&first).is_none() && (again == first || silent_or(&again, &not_kept)),
        )?;
        scene.is_in_state((&["ML-001", "ML-033"], "3.3, B"), REQUESTER, request.exchange, &[state::OPEN])?;
        let (_, issued) = scene.is_issued(&["MS-023"], REQUESTER)?;
        let _ = scene.sends(REQUESTER, &request)?;
        let closed = [state::REVOKED, state::UNKNOWN];
        scene.is_in_state((&["ML-007"], "3.3, 4.2"), REQUESTER, request.exchange, &closed)?;
        let other_device = scene.new_device()?;
        scene.opens(once, other_device, &issued, true)?;
        scene.stand.restart(HOST)?;
        scene.refuses(other_device)?;
        let late = scene.sends(REQUESTER, &request)?;
        scene.stand.check_membership(
            &["MS-028", "ML-035"],
            "4.4, B; application-protocols.md 3.6",
            "a copy that comes after a restart of the host is not executed",
            &told(&late),
            late == [Message::error(request.exchange, code::OUTCOME_UNKNOWN)],
        )?;
        scene.is_in_state((&["ML-035"], "3.3, B"), REQUESTER, request.exchange, &[state::UNKNOWN])?;
        if let Some(shown) = shown {
            scene.opens(once, device, &shown, false)?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}
