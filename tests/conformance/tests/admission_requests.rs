// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The code number names an admission request to the application (api.md 8.3, format 8.5): a host holds no two
//! requests under one, though anyone on the network can repeat the salt of a short bootstrapping code, which
//! goes in the clear; and what the group owner decides on one request leaves the other request of the same
//! device as it is.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, CapturedDevice, bootstrap_captured, bootstrap_captured_device, bytes_of};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::core_commands::short_code_of;
use cpb_conformance::group::{CODE_VALID_SECONDS, hosted_group, new_device, settle_network, step, step_ok};
use cpb_conformance::json;
use cpb_conformance::observe::{deliver_holding, required, sent_by_device};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::commands::AdmissionRequest;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4144_4d49_5353_494f;
/// The display name the first new device proposes, and that of the other.
const FIRST_NAME: &[u8] = b"first device";
const OTHER_NAME: &[u8] = b"other device";
/// How many times the other device announces itself: a host with two short codes open may try either first.
const ANNOUNCEMENTS: usize = 2;
/// The requests of a device that comes with two codes.
const TWO_REQUESTS: usize = 2;

/// When the other device repeats the salt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repeats {
    /// The host holds the admission request of the first device.
    OnceTheRequestWaits,
    /// The bootstrap acknowledgment of the first device is still on its way.
    BeforeTheAcknowledgment,
}

/// The first device issues a short code, a person types it on the host and opens the window; what the device
/// sends at `held` stays undelivered. Gives the device and the messages held.
fn first_device(
    world: &mut World,
    test: &str,
    (host, suite): (usize, cpb_cipher_suite),
    repeats: Repeats,
) -> Result<(usize, Vec<Envelope>), Failure> {
    let device = new_device(world, test, "first device", suite)?;
    let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3, format 8.6", issued)?;
    let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
    step_ok(world, test, "api.md 7.3, format 8.6", entered)?;
    let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, FIRST_NAME)?;
    step_ok(world, test, "api.md 7.3, format 8.6", opened)?;
    let sender = Participant::Device(device);
    let held = deliver_holding(world, |envelope| {
        repeats == Repeats::BeforeTheAcknowledgment
            && envelope.from == sender
            && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
    })?;
    Ok((device, held))
}

/// Another device, whose short code a person typed on the host too, announces itself with the salt that the
/// first device sent in the clear.
fn repeats_the_salt(
    world: &mut World,
    captured: &Captured,
    test: &str,
    (host, first): (usize, usize),
    suite: cpb_cipher_suite,
) -> Result<CapturedDevice, Failure> {
    let other = captured.add(world, "other device", suite)?;
    let announcement = sent_by_device(world, first, cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT)
        .into_iter()
        .next()
        .ok_or("the first device sent no short code announcement")?;
    let read = captured.read(world, &other, &announcement.bytes)?;
    let salt = bytes_of(&read.value, "pbkdf_salt")?;
    let digits = short_code_of(usize::try_from(short_code_digits(suite)).map_err(|_| "digits beyond a size")?);
    let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
    step_ok(world, test, "api.md 7.3, format 8.6", entered)?;
    for _ in 0..ANNOUNCEMENTS {
        let fields = [
            ("digits", json::hex(digits.as_bytes())),
            ("proposed_name", json::hex(OTHER_NAME)),
            ("pbkdf_salt", json::hex(&salt)),
        ];
        captured.command(world, &other, "announce_short_code", fields)?;
        settle_network(world, test)?;
    }
    Ok(other)
}

/// What the host does with the code number of the one request it holds.
#[derive(Debug)]
struct Decided {
    /// `cpb_core_draft_add_member` adds the device of the request: its line is where the call says.
    adds_that_device: bool,
    /// `cpb_core_drop_admission_request` returns `CPB_STATUS_OK`, and the host holds no request under the
    /// number.
    refuses: bool,
    /// The draft then has no line of the device.
    line_is_gone: bool,
}

/// The group owner adds the device of `request` to a draft by its code number, then refuses it.
fn decide(world: &mut World, test: &str, host: usize, request: &AdmissionRequest) -> Result<Decided, Failure> {
    let begun = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.3", begun)?;
    let (added, line) = world.draft_add_member(host, Some(&request.code_number), FIRST_NAME)?;
    let (found, found_at) = world.draft_find_member(host, &request.device)?;
    let dropped = world.drop_admission_request(host, &request.code_number)?;
    let left = world.admission_requests(host)?.1;
    let (found_after, _) = world.draft_find_member(host, &request.device)?;
    Ok(Decided {
        adds_that_device: added.is_ok() && found.is_ok() && line == found_at,
        refuses: dropped.is_ok() && !left.iter().any(|other| other.code_number == request.code_number),
        line_is_gone: !found_after.is_ok(),
    })
}

/// A new device comes with a short code, and another, whose own short code is typed on the host as well,
/// announces itself with the salt of the first: once the request of the first waits, and before its bootstrap
/// acknowledgment arrives. The host holds one admission request under the number, never two: the one of the
/// first device where it held it already. The code number then names that device to every function that takes
/// it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_holds_no_two_admission_requests_under_one_code_number() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/admission_requests.rs::a_host_holds_no_two_admission_requests_under_one_code_number";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for (suite, repeats) in suites
        .into_iter()
        .flat_map(|suite| [Repeats::OnceTheRequestWaits, Repeats::BeforeTheAcknowledgment].map(|when| (suite, when)))
    {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let (first, held) = first_device(&mut world, TEST, (host, suite), repeats)?;
        let first_key = world.device_key(first)?;
        let before = world.admission_requests(host)?.1;
        step(
            &world,
            TEST,
            "format 8.5, 8.6; api.md 8.3",
            "the host holds the admission request of a new device from its bootstrap acknowledgment on",
            &format!("{} admission requests, {} messages held back", before.len(), held.len()),
            if repeats == Repeats::OnceTheRequestWaits { before.len() == 1 } else { !held.is_empty() },
        )?;
        let mark = world.mark();
        repeats_the_salt(&mut world, &captured, TEST, (host, first), suite)?;
        for envelope in &held {
            let _ = world.inject(Participant::Device(host), &envelope.from_address, envelope.bytes.clone())?;
        }
        settle_network(&mut world, TEST)?;
        let names_the_number =
            world.logs_since(Participant::Device(host), mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_ONCE);
        let requests = world.admission_requests(host)?.1;
        let of_the_first = requests.iter().filter(|request| request.device_key == first_key).count();
        let [request] = requests.as_slice() else {
            let observed = format!(
                "{suite:?}, {repeats:?}: {} admission requests, {of_the_first} of the first device, their code \
                 numbers distinct: {}",
                requests.len(),
                are_distinct(&requests)
            );
            record(&world, one_request_claim(TEST), &observed, false)?;
            failed.push(observed);
            continue;
        };
        let decided = decide(&mut world, TEST, host, request)?;
        let held_first = repeats == Repeats::BeforeTheAcknowledgment || (of_the_first == 1 && before == requests);
        let held =
            held_first && names_the_number && decided.adds_that_device && decided.refuses && decided.line_is_gone;
        let observed = format!(
            "{suite:?}, {repeats:?}: one admission request, of the first device {of_the_first}, CPB_CHECK_ONCE in the log {names_the_number}; {decided:?}"
        );
        if record(&world, one_request_claim(TEST), &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether no two of `requests` have one code number.
fn are_distinct(requests: &[AdmissionRequest]) -> bool {
    requests
        .iter()
        .enumerate()
        .all(|(place, request)| !requests.iter().take(place).any(|other| other.code_number == request.code_number))
}

/// The claim of `a_host_holds_no_two_admission_requests_under_one_code_number`.
fn one_request_claim(test: &str) -> cpb_conformance::Claim<'_> {
    required(
        test,
        &[],
        "format 8.5, 8.6; api.md 8.3, A.1",
        "a host that holds the admission request of a device that came with a short code, or is about to, holds no \
         second one for another device that announces itself with the same pbkdf_salt: it discards the message that \
         would make one, with CPB_CHECK_ONCE in the log, the request it held stays, and \
         cpb_core_draft_add_member and cpb_core_drop_admission_request with the code number act on its device alone",
    )
}

/// A new device was bootstrapped with a code it issued itself, and the host holds its admission request under
/// the number of that code. A person gives the host the same code again: the host accepts it no more, since a
/// second device that came with it would have a request under the same number.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_code_whose_number_a_request_holds_is_not_accepted_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/admission_requests.rs::a_code_whose_number_a_request_holds_is_not_accepted_again";
    let mut world = World::new(SEED);
    let host = hosted_group(&mut world, TEST, life_cycle_suite())?.host.device;
    let device = new_device(&mut world, TEST, "device with its own code", life_cycle_suite())?;
    let (issued, code) = world.issue_device_bootstrapping_code(device)?;
    step_ok(&world, TEST, "api.md 7.2, format 8.1", issued)?;
    let (accepted, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
    step_ok(&world, TEST, "api.md 7.2, format 8.1", accepted)?;
    let begun = world.start_bootstrapping(device, &code, FIRST_NAME)?;
    step_ok(&world, TEST, "api.md 7.2, format 8.2", begun)?;
    settle_network(&mut world, TEST)?;
    let before = world.admission_requests(host)?.1;
    step(
        &world,
        TEST,
        "format 8.5",
        "the host holds the admission request of the device that came with its own code",
        &format!("{} admission requests", before.len()),
        before.len() == 1,
    )?;
    let mark = world.mark();
    let (again, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
    settle_network(&mut world, TEST)?;
    let participant = Participant::Device(host);
    let is_quiet = world.stores_asked_since(participant, mark).is_empty()
        && world.events_since(participant, mark).is_empty()
        && world.sent_since(participant, mark).is_empty();
    let is_kept = world.admission_requests(host)?.1 == before;
    let claim = required(
        TEST,
        &[],
        "format 8.5; api.md 7.2, 8.3, A.4",
        "cpb_core_accept_bootstrapping_code returns CPB_STATUS_INVALID_ARGUMENT for a code whose code number an \
         admission request of the host has, and changes nothing: no store request, event or message, and the host \
         holds the same request",
    );
    let observed = format!("{:?}, gave nothing {is_quiet}, holds the same request {is_kept}", again.status);
    let held = again.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && is_quiet && is_kept;
    let outcome = record(&world, claim, &observed, held)?;
    let failed: Vec<String> = (outcome == Outcome::Failed).then_some(observed).into_iter().collect();
    fail_if_any(TEST, SEED, &failed)
}

/// A device comes with two codes, one after the other, so that the host holds two admission requests of it
/// under two code numbers. The group owner adds it to a draft by one of them and refuses it by the other: that
/// refuses the device, so its line leaves the draft (api.md A.1), and the host holds the first request still.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refused_request_leaves_the_other_of_the_same_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/admission_requests.rs::a_refused_request_leaves_the_other_of_the_same_device";
    let mut failed = Vec::new();
    for added in 0..TWO_REQUESTS {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let host = group.host.device;
        let device = bootstrap_captured(&mut world, TEST, &captured, &group, "device with two codes")?;
        bootstrap_captured_device(&mut world, TEST, &captured, &group, &device, "device with two codes")?;
        let requests = world.admission_requests(host)?.1;
        let of_the_device = requests.iter().all(|request| request.device == device.reference);
        step(
            &world,
            TEST,
            "format 8.2, 8.5",
            "the host holds the admission requests of a device that came with two codes, each under its code number",
            &format!("{} admission requests, distinct code numbers {}", requests.len(), are_distinct(&requests)),
            requests.len() == TWO_REQUESTS && of_the_device && are_distinct(&requests),
        )?;
        let chosen = requests.get(added).ok_or("no such request")?;
        let refused = requests.iter().find(|request| *request != chosen).ok_or("no other request")?;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let (call, _) = world.draft_add_member(host, Some(&chosen.code_number), OTHER_NAME)?;
        step_ok(&world, TEST, "api.md 8.3", call)?;
        let dropped = world.drop_admission_request(host, &refused.code_number)?;
        step_ok(&world, TEST, "api.md 8.3", dropped)?;
        let (found, _) = world.draft_find_member(host, &device.reference)?;
        let left = world.admission_requests(host)?.1;
        let kept = [
            ("its line is no longer in the draft", !found.is_ok()),
            ("the host holds the other request alone", left == [chosen.clone()]),
        ];
        let claim = required(
            TEST,
            &[],
            "format 8.5; api.md 8.3, A.1",
            "cpb_core_drop_admission_request deletes the admission request of the code number it names and no other, \
             and removes the line of its device from the draft, also where the group owner added it with another \
             request of that device",
        );
        let observed = format!("added with request {added} of {TWO_REQUESTS}, the other refused: {kept:?}");
        let held = kept.iter().all(|(_, is_so)| *is_so);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
