// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The codes of new devices on the host (membership-request.md 3.1 to 3.3, 4): what a group member of another maker
//! conveys or obtains there, and what it hears of it.

use cpb_application_protocols_sys::cpb_code_means;
use cpb_application_protocols_tests::membership::{MembershipBody, state};
use cpb_application_protocols_tests::membership_scenes::{
    CODE_SECONDS, CodeKind, HOST, NewCode, OTHER, REQUESTER, Scene, code_kinds, issued_code_packets, other_digits,
    roomy_host, short_code_digits,
};
use cpb_application_protocols_tests::messages::{ExchangeId, Message, REQUEST_HEADER_LENGTH, Request, code};
use cpb_application_protocols_tests::scenes::{code_of, told};
use cpb_application_protocols_tests::stand::suite_of_the_run;
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::manage::update_owner_key_on;
use cpb_sys::cpb_cipher_suite;

/// The seed of every run in this file.
const SEED: u64 = 0x434F_4445;
/// The bytes of the kind and the exchange in a response.
const RESPONSE_HEADER: usize = 9;
/// The bytes of a code before its secret, and of its secret and its key reference, which a whole code of a new device
/// has in a cipher suite with a hash of 32 and of 48 bytes (membership-request.md 6.2).
const DEVICE_CODE: usize = 73;
const DEVICE_CODE_WITH_LONG_HASH: usize = 89;

/// The bytes of the response with an issued code in the cipher suite (membership-request.md 6.2).
const fn issued_code_size(suite: cpb_cipher_suite) -> usize {
    match suite {
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING => 164,
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING => 2708,
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384 => 2740,
        cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM => 244,
        _ => 181,
    }
}

/// A conveyed code brings its new device once: it is open until the device comes in, then the host holds the admission
/// request and knows who conveyed the code, and the decision of the group owner becomes its state.
///
/// Requirement: MP-007
/// Requirement: MS-003
/// Requirement: MS-004
/// Requirement: MS-005
/// Requirement: MS-006
/// Requirement: MS-015
/// Requirement: ML-001
/// Requirement: ML-002
/// Requirement: ML-003
/// Requirement: ML-004
/// Requirement: ML-013
/// Requirement: ML-014
/// Requirement: ML-015
/// Requirement: ML-020
/// Requirement: ML-021
/// Requirement: ML-022
/// Requirement: ML-025
/// Requirement: ML-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_conveyed_code_brings_its_new_device() -> Result<(), Failure> {
    let test = test_name!("a_conveyed_code_brings_its_new_device");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        for admitted in [true, false] {
            let (device, shown) = scene.device_with_code(kind)?;
            let body = shown.conveyed().write();
            let long_hash =
                suite_of_the_run()? == cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384;
            let expected = match (kind, long_hash) {
                (CodeKind::Short, _) => short_code_digits()?.unwrap_or_default().saturating_add(2),
                (CodeKind::Device, true) => DEVICE_CODE_WITH_LONG_HASH,
                (CodeKind::Device, false) => DEVICE_CODE,
            };
            scene.stand.check_membership(
                &["ML-014", "ML-015", "ML-020", "ML-021"],
                "6.2",
                &format!("the body of the request with a code of the kind {kind:?} has {expected} bytes"),
                &format!("{} bytes", body.len()),
                body.len() == expected,
            )?;
            let exchange = scene.is_taken((&["MS-006", "ML-022"], "3.1"), REQUESTER, &shown.conveyed())?;
            let open = (["ML-001", "ML-025", "ML-026"].as_slice(), "3.3");
            scene.is_in_state(open, REQUESTER, exchange, &[state::OPEN])?;
            scene.opens((&["MS-003", "MS-004", "MS-005"], "3.1"), device, &shown, true)?;
            scene.is_in_state((&["ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
            let origin = scene.origin_of(device)?;
            let requester = scene.stand.reference(REQUESTER)?;
            scene.stand.check_membership(
                &["MP-007"],
                "4.3",
                "the host knows that the requester conveyed the code of the new device",
                &format!("{origin:02x?}"),
                origin == Some((requester, cpb_code_means::CPB_CODE_MEANS_CONVEYED)),
            )?;
            let (row, decided) = if admitted {
                scene.admits()?;
                ("ML-003", state::ADMITTED)
            } else {
                scene.refuses(device)?;
                ("ML-004", state::REFUSED)
            };
            // How long the host remembers a code that is no longer open is its own choice.
            scene.is_in_state((&[row, "MS-015"], "3.3"), REQUESTER, exchange, &[decided, state::UNKNOWN])?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// The host issues a code that names no new device: the first that comes with it is bootstrapped, and no other.
///
/// Requirement: MP-007
/// Requirement: MS-005
/// Requirement: MS-008
/// Requirement: MS-009
/// Requirement: MS-038
/// Requirement: ML-023
/// Requirement: ML-024
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_issued_code_brings_any_one_new_device() -> Result<(), Failure> {
    let test = test_name!("an_issued_code_brings_any_one_new_device");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let request = scene.request_of(REQUESTER, &MembershipBody::Issue.write())?;
    let length = Message::Request(request).write().len();
    scene.stand.check_membership(
        &["ML-023"],
        "6.2",
        "the request for a code has 18 bytes",
        &format!("{length} bytes"),
        length == REQUEST_HEADER_LENGTH.saturating_add(1),
    )?;
    let (exchange, issued) = scene.is_issued(&["MS-008", "MS-038"], REQUESTER)?;
    let NewCode::Whole(bytes) = &issued else { return Err(Failure::from("an issued code is a whole one")) };
    let (length, expected) = (bytes.len().saturating_add(RESPONSE_HEADER), issued_code_size(suite_of_the_run()?));
    scene.stand.check_membership(
        &["MS-009", "ML-024"],
        "3.2, 6.2",
        &format!("the response has {expected} bytes, those of a code that names no device"),
        &format!("{length} bytes"),
        length == expected,
    )?;
    scene.is_in_state((&["ML-001"], "3.3"), REQUESTER, exchange, &[state::OPEN])?;
    let (first, second) = (scene.new_device()?, scene.new_device()?);
    scene.opens((&["MS-008", "MS-009"], "3.2"), first, &issued, true)?;
    scene.opens((&["MS-005"], "3.1, 3.2"), second, &issued, false)?;
    scene.is_in_state((&["ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
    let origin = scene.origin_of(first)?;
    let requester = scene.stand.reference(REQUESTER)?;
    scene.stand.check_membership(
        &["MP-007"],
        "4.3",
        "the host knows that the requester obtained the code of the new device",
        &format!("{origin:02x?}"),
        origin == Some((requester, cpb_code_means::CPB_CODE_MEANS_OBTAINED)),
    )?;
    scene.admits()?;
    scene.is_in_state((&["ML-003"], "3.3"), REQUESTER, exchange, &[state::ADMITTED, state::UNKNOWN])?;
    scene.stand.finish()
}

/// A requester that takes one data packet of a response gets an issued code where one packet holds it, and the error
/// `response_too_long` where it does not.
///
/// Requirement: MS-019
/// Requirement: MS-038
/// Requirement: ML-024
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_issued_code_has_to_fit_the_response() -> Result<(), Failure> {
    let test = test_name!("an_issued_code_has_to_fit_the_response");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let request = scene.request_of(REQUESTER, &MembershipBody::Issue.write())?;
    let answers = scene.sends(REQUESTER, &Request { max_response_length: 1, ..request })?;
    let (fits, refused) = (issued_code_packets()? == 1, code_of(&answers) == Some(code::RESPONSE_TOO_LONG));
    scene.stand.check_membership(
        &["MS-019", "MS-038", "ML-024"],
        "3.5, 6.2",
        &format!("one data packet holds the code: {fits}"),
        &told(&answers),
        answers.len() == 1 && fits != refused && (refused || code_of(&answers).is_none()),
    )?;
    // Whatever became of that one, the requester obtains the next.
    let (_, issued) = scene.is_issued(&["MS-008"], REQUESTER)?;
    let device = scene.new_device()?;
    scene.opens((&["MS-008"], "3.2"), device, &issued, true)?;
    scene.stand.finish()
}

/// A code closes when the time of the host passes, and not before.
///
/// Requirement: MS-005
/// Requirement: MS-008
/// Requirement: ML-005
/// Requirement: ML-019
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_code_closes_when_its_time_passes() -> Result<(), Failure> {
    let test = test_name!("a_code_closes_when_its_time_passes");
    for kind in code_kinds()?.into_iter().map(Some).chain([None]) {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let device = scene.new_device()?;
        let (exchange, shown) = match kind {
            Some(kind) => {
                let shown = scene.shows(device, kind)?;
                (scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?, shown)
            }
            None => scene.is_issued(&["MS-008"], REQUESTER)?,
        };
        scene.passes(CODE_SECONDS.saturating_sub(1))?;
        scene.is_in_state((&["ML-001", "ML-019"], "3.3, 6.1"), REQUESTER, exchange, &[state::OPEN])?;
        scene.passes(1)?;
        let expired = (["MS-005", "MS-008", "ML-005", "ML-019"].as_slice(), "3.1 to 3.3, 6.1");
        scene.is_in_state(expired, REQUESTER, exchange, &[state::EXPIRED, state::UNKNOWN])?;
        scene.opens(expired, device, &shown, false)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A conveyed short code that fails its checks on the host closes after as many attempts as one typed there, no earlier
/// and no later.
///
/// Requirement: MS-027
/// Requirement: ML-006
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_short_code_closes_after_failed_checks() -> Result<(), Failure> {
    let test = test_name!("a_short_code_closes_after_failed_checks");
    if short_code_digits()?.is_none() {
        return Ok(());
    }
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let (device, shown) = scene.device_with_code(CodeKind::Short)?;
    let NewCode::Digits(digits) = shown else { return Err(Failure::from("a short code has digits")) };
    let wrong = NewCode::Digits(other_digits(&digits));
    let exchange = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &wrong.conveyed())?;
    scene.fails_attempts(device, Scene::attempts_that_close()?.saturating_sub(1))?;
    let counted = (["MS-027", "ML-006"].as_slice(), "3.3, 4.4");
    scene.is_in_state(counted, REQUESTER, exchange, &[state::OPEN])?;
    scene.fails_attempts(device, 1)?;
    scene.is_in_state(counted, REQUESTER, exchange, &[state::CHECKS_FAILED, state::UNKNOWN])?;
    scene.stand.finish()
}

/// A person on the host closes a code before its time.
///
/// Requirement: ML-007
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_person_on_the_host_closes_a_code() -> Result<(), Failure> {
    let test = test_name!("a_person_on_the_host_closes_a_code");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (device, shown) = scene.device_with_code(kind)?;
        let exchange = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        scene.a_person_closes_the_last_code()?;
        let closed = (["ML-007"].as_slice(), "3.3");
        scene.is_in_state(closed, REQUESTER, exchange, &[state::REVOKED, state::UNKNOWN])?;
        scene.opens(closed, device, &shown, false)?;
        // The same code is taken again.
        let again = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        scene.is_in_state((&["ML-001"], "3.3"), REQUESTER, again, &[state::OPEN])?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// An owner key update closes a code that the host issued, and leaves open one that a new device issued.
///
/// Requirement: ML-007
/// Requirement: ML-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_owner_key_update_closes_an_issued_code() -> Result<(), Failure> {
    let test = test_name!("an_owner_key_update_closes_an_issued_code");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (device, shown) = scene.device_with_code(kind)?;
        let conveyed = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        let (issued, _) = scene.is_issued(&["MS-008"], OTHER)?;
        let host = scene.stand.group.host.device;
        update_owner_key_on(&mut scene.stand.world, test, &scene.stand.group, host)?;
        scene.stand.settle()?;
        scene.stand.next_group_state(&[])?;
        let updated = (["ML-007", "ML-038"].as_slice(), "3.3, B");
        scene.is_in_state(updated, OTHER, issued, &[state::REVOKED, state::UNKNOWN])?;
        scene.is_in_state(updated, REQUESTER, conveyed, &[state::OPEN])?;
        scene.opens(updated, device, &shown, true)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// The host says `unknown` of an exchange that brought no code: one that never was, one it refused, one of a question,
/// and one of another group member. After its restart it says so of every code that was open.
///
/// Requirement: MS-010
/// Requirement: MS-011
/// Requirement: MS-012
/// Requirement: ML-008
/// Requirement: ML-016
/// Requirement: ML-035
/// Requirement: ML-037
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_knows_nothing_of_other_codes() -> Result<(), Failure> {
    let test = test_name!("the_host_knows_nothing_of_other_codes");
    for kind in code_kinds()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (device, shown) = scene.device_with_code(kind)?;
        let refused = scene.asks_in_bytes(REQUESTER, &[])?.0;
        let open = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        let unknown = (["MS-010", "MS-011", "ML-008", "ML-016"].as_slice(), "3.3");
        let later = ExchangeId::new(open.boot_count, u32::MAX);
        let of_another_session = ExchangeId::new(open.boot_count.saturating_add(1), open.exchange_number);
        for never in [refused, later, of_another_session, ExchangeId::new(0, 0)] {
            scene.is_in_state(unknown, REQUESTER, never, &[state::UNKNOWN])?;
        }
        scene.is_in_state(unknown, OTHER, open, &[state::UNKNOWN])?;
        // A requester that began another session asks with the identifier it has kept.
        scene.stand.new_session(REQUESTER)?;
        scene.is_in_state((&["MS-010", "ML-037"], "3.3, B"), REQUESTER, open, &[state::OPEN])?;
        scene.stand.restart(HOST)?;
        let forgotten = (["MS-012", "ML-008", "ML-035"].as_slice(), "3.3, B");
        scene.is_in_state(forgotten, REQUESTER, open, &[state::UNKNOWN])?;
        scene.opens(forgotten, device, &shown, false)?;
        // A person enters it again.
        let again = scene.is_taken((&["MS-006", "ML-035"], "3.1, B"), REQUESTER, &shown.conveyed())?;
        scene.is_in_state((&["ML-001"], "3.3"), REQUESTER, again, &[state::OPEN])?;
        scene.stand.finish()?;
    }
    Ok(())
}
