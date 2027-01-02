// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changed bodies of Membership Request (membership-request.md) for a device with the library, from a device of
//! another maker, each judged by the second reader, and changed records for the host.
//!
//! `CPB_FUZZ_INPUTS` sets the number of inputs of each fuzzer and `CPB_FUZZ_SEED` which they are; a finding
//! begins with the two that repeat it.

use cpb_application_protocols_sys::{cpb_code_state, cpb_exchange_outcome, cpb_protocols_status};
use cpb_application_protocols_tests::membership::{
    MEMBERSHIP_REQUEST, MembershipBody, code_kind, form, has_the_form_of_a_code, is_short_code, operation, read_state,
    state,
};
use cpb_application_protocols_tests::membership_calls::{MembershipHost, read_code_state};
use cpb_application_protocols_tests::membership_scenes::{
    CODE_SECONDS, CodeKind, HOST, OTHER, REQUESTER, Scene, code_kinds, roomy_host, short_code_digits,
};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, code, hex};
use cpb_application_protocols_tests::protocols::Ended;
use cpb_application_protocols_tests::scenes::{changed, code_of, one_of, told, told_outcome};
use cpb_application_protocols_tests::stand::OK;
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::fuzz::{Watchdog, inputs, progress, run_seed, to_repeat};
use cpb_simulator::Random;

/// The seed the seeds of the runs come from, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x464D_454D;
/// The inputs one group takes, so that the history a run reads stays short.
const INPUTS_PER_GROUP: u64 = 40;
/// The bytes of a bootstrapping code before its fields: its versions, its kind and its length (format.md 3).
const CODE_HEADER_LENGTH: usize = 7;

type Outcome = cpb_exchange_outcome;

/// Whether the bytes have the form of a code of this kind, as `good` is one.
fn has_the_form_of(bytes: &[u8], kind: u8, good: &[u8]) -> bool {
    has_the_form_of_a_code(bytes, kind, good.len().saturating_sub(CODE_HEADER_LENGTH))
}

/// Whether the host may answer the body `read` so.
fn is_answered_well(
    read: &Result<MembershipBody, u16>,
    good: &[u8],
    exchange: ExchangeId,
    answers: &[Message],
) -> bool {
    let empty = [Message::response(exchange, &[])];
    let malformed = [Message::error(exchange, code::MALFORMED_REQUEST)];
    let body = match answers {
        [Message::Response { exchange: answered, body }] if *answered == exchange => Some(body.as_slice()),
        _ => None,
    };
    match read {
        Err(error) => answers.len() == 1 && code_of(answers) == Some(*error),
        Ok(MembershipBody::Convey { form: form::SHORT_CODE, code: digits }) => {
            let opens = std::str::from_utf8(digits).is_ok_and(is_short_code);
            if opens { answers == empty } else { answers == malformed }
        }
        Ok(MembershipBody::Convey { code: conveyed, .. }) if conveyed == good => answers == empty,
        Ok(MembershipBody::Convey { code: conveyed, .. }) => {
            answers == malformed || (has_the_form_of(conveyed, code_kind::OF_A_NEW_DEVICE, good) && answers == empty)
        }
        Ok(MembershipBody::Issue) => body.is_some_and(|body| !body.is_empty()),
        Ok(MembershipBody::State(_)) => {
            body.is_some_and(|body| matches!(body, [value] if (state::OPEN..=state::UNKNOWN).contains(value)))
        }
        Ok(MembershipBody::Leave) => answers == empty,
    }
}

/// The host answers a changed request as the second reader reads it, and no request stops it: the code of a new device that
/// comes after all of them is opened.
///
/// Requirement: MP-002
/// Requirement: MS-001
/// Requirement: MS-007
/// Requirement: MS-019
/// Requirement: ML-013
/// Requirement: ML-029
/// Requirement: ML-032
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_requests_of_members() -> Result<(), Failure> {
    let test = test_name!("fuzz_requests_of_members");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let (total, digits) = (inputs(), short_code_digits()?);
    let mut given = 0;
    while given < total {
        let mut scene = Scene::plain(test, random.next_u64(), roomy_host())?;
        let mut seeds = vec![MembershipBody::Issue.write(), MembershipBody::Leave.write()];
        for kind in code_kinds()? {
            seeds.push(scene.device_with_code(kind)?.1.conveyed().write());
        }
        let (device, shown) = scene.device_with_code(CodeKind::Device)?;
        let MembershipBody::Convey { code: good, .. } = shown.conveyed() else {
            return Err(Failure::from("the code of a new device is conveyed"));
        };
        let boot_count = scene.stand.state(REQUESTER)?.boot_count;
        seeds.push(MembershipBody::State(ExchangeId::new(boot_count, 1)).write());
        for input in given..total.min(given + INPUTS_PER_GROUP) {
            let body = changed(&mut random, &seeds);
            let body = body.get(..1000).unwrap_or(&body);
            let label = format!("{}: input {input}, {}", to_repeat(seed, input), hex(body));
            let read = MembershipBody::read(body, digits);
            let (exchange, answers) = watchdog
                .watch(watchdog.too_long(test, "3", scene.stand.world.seed, &label), || {
                    scene.asks_in_bytes(REQUESTER, body)
                })?;
            scene.stand.check_membership(
                &["MP-002", "MS-001", "MS-007", "MS-019", "ML-013", "ML-029", "ML-032"],
                "3, 7",
                "the host answers what the second reader reads, or with the error it names",
                &format!("{label}, read as {read:?}: {}", told(&answers)),
                is_answered_well(&read, &good, exchange, &answers),
            )?;
        }
        scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        scene.stand.finish()?;
    }
    Ok(())
}

/// Whether the exchange of the request `asked` may end so after a response with this body; `issued` is a code of the host.
fn is_understood_well(asked: &MembershipBody, body: &[u8], issued: &[u8], ended: Option<&Ended>) -> bool {
    let Some(ended) = ended else { return false };
    let taken = ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE && ended.response == body;
    let not_understood = ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD;
    match asked {
        MembershipBody::Convey { .. } | MembershipBody::Leave if body.is_empty() => taken,
        MembershipBody::Issue if body == issued => taken,
        MembershipBody::Issue if has_the_form_of(body, code_kind::OF_THE_HOST, issued) => taken || not_understood,
        MembershipBody::State(_) if !body.is_empty() => taken,
        _ => not_understood,
    }
}

/// A requester given a changed response has the outcome that the second reader says, and reads the state in it, or none.
///
/// Requirement: MP-002
/// Requirement: MS-014
/// Requirement: ML-022
/// Requirement: ML-026
/// Requirement: ML-028
/// Requirement: ML-030
/// Requirement: ML-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_responses_of_the_host() -> Result<(), Failure> {
    let test = test_name!("fuzz_responses_of_the_host");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let mut given = 0;
    while given < total {
        let mut scene = Scene::asking(test, random.next_u64())?;
        let host = scene.stand.group.host.device;
        let issued = scene.stand.world.issue_bootstrapping_code(host, CODE_SECONDS, None)?.1.code;
        let boot_count = scene.stand.state(REQUESTER)?.boot_count;
        let mut questions =
            vec![MembershipBody::Issue, MembershipBody::State(ExchangeId::new(boot_count, 1)), MembershipBody::Leave];
        for kind in code_kinds()? {
            questions.push(scene.device_with_code(kind)?.1.conveyed());
        }
        let seeds = [Vec::new(), issued.clone(), vec![state::OPEN], vec![state::UNKNOWN, 0], vec![operation::LEAVE]];
        for input in given..total.min(given + INPUTS_PER_GROUP) {
            let asked = one_of(&mut random, &questions).cloned().unwrap_or(MembershipBody::Issue);
            let body = changed(&mut random, &seeds);
            let body = body.get(..1000).unwrap_or(&body);
            let label = format!("{}: input {input}, {asked:02x?}, {}", to_repeat(seed, input), hex(body));
            let exchange = scene.has_called(&asked)?;
            scene.stand.settle()?;
            scene.stand.plain_messages(HOST)?;
            let ended = watchdog.watch(watchdog.too_long(test, "3", scene.stand.world.seed, &label), || {
                let answer = Message::response(exchange, body);
                scene.stand.plain_message(HOST, REQUESTER, MEMBERSHIP_REQUEST, &answer)?;
                scene.stand.outcome(REQUESTER, exchange)
            })?;
            scene.stand.check_membership(
                &["MP-002", "ML-022", "ML-026", "ML-028", "ML-031"],
                "3, 7",
                "the outcome is what the second reader says of the response",
                &format!("{label}: {}", told_outcome(ended.as_ref())),
                is_understood_well(&asked, body, &issued, ended.as_ref()),
            )?;
            let (status, read) = read_code_state(body);
            let expected = body.first().map(|value| cpb_code_state(u32::from(read_state(*value))));
            scene.stand.check_membership(
                &["MS-014", "ML-030"],
                "3.3",
                &format!("the state {expected:?}"),
                &format!("{label}: {status:?} {read:?}"),
                expected.map_or(status != OK, |expected| (status, read) == (OK, expected)),
            )?;
        }
        given = given.saturating_add(INPUTS_PER_GROUP).min(total);
        progress(test, given, total);
        scene.stand.finish()?;
    }
    Ok(())
}

/// A host given changed records takes each or says that it is none of its records, and then still does its work. Nonvolatile
/// memory is read back as it was written, so that which of them it takes is its own choice.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn fuzz_records_of_the_host() -> Result<(), Failure> {
    let test = test_name!("fuzz_records_of_the_host");
    let seed = run_seed(SEED)?;
    let mut random = Random::new(seed);
    let watchdog = Watchdog::start();
    let total = inputs();
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    scene.is_taken((&["MS-017"], "3.4"), OTHER, &MembershipBody::Leave)?;
    scene.brings(REQUESTER, CodeKind::Device)?;
    let number = scene.admission_requests()?.first().map(|request| request.code_number.clone()).unwrap_or_default();
    let records = scene.stand.membership_host(HOST)?.records();
    let members: Vec<Vec<u8>> = records.keys().cloned().collect();
    let seeds: Vec<Vec<u8>> = records.values().cloned().collect();
    for input in 0..total {
        let bytes = changed(&mut random, &seeds);
        let label = format!("{}: input {input}, {}", to_repeat(seed, input), hex(&bytes));
        let (status, allowed) =
            watchdog.watch(watchdog.too_long(test, "5.2", scene.stand.world.seed, &label), || {
                let host = MembershipHost::make(std::ptr::null_mut(), roomy_host())
                    .map_err(|status| Failure::from(format!("no host: {status:?}")))?;
                let member = one_of(&mut random, &members).cloned().unwrap_or_default();
                let status = host.load_record(&member, &bytes)?;
                host.origin(&number)?;
                while host.poll_notice().map_err(|violation| Failure::from(violation.to_string()))?.is_some() {}
                let allowed = host.allow(&member, true, true)?;
                let _ = host.wipe();
                Ok::<_, Failure>((status, allowed))
            })?;
        let refused = status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
        scene.stand.check_membership(
            &[],
            "5.2",
            "the host takes the record or refuses it, and goes on",
            &format!("{label}: {status:?}, then {allowed:?}"),
            (refused || (status == OK)) && allowed == OK && (refused || !bytes.is_empty()),
        )?;
        progress(test, input + 1, total);
    }
    scene.stand.finish()
}
