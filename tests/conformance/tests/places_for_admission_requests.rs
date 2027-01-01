// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A bootstrapping that a host begins ends in an admission request, so it takes one of the places of
//! `cpb_core_limits.max_admission_requests` from the first message that the host answers (format 8.5; api.md 10). A
//! device that comes while every place is taken, by requests or by bootstrappings under way, gets no answer and may
//! announce itself again; none is led to the end of the exchange and then left without a request. An exchange with a
//! short code that has been silent for a minute holds no place any more, since anyone may begin one.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_suites, skip_without_short_code};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, hosted_group_with, new_device, settle_network, step, step_ok,
};
use cpb_conformance::observe::{first_of_kind, milliseconds, required, sent_kinds};
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x504C_4143_4553_5F52;
/// The places for admission requests of the host.
const ONE_ADMISSION_REQUEST: u32 = 1;
/// How long an exchange with a short code is silent before its place is free, in seconds.
const SILENT_SECONDS: u32 = 60;
const ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT;
const ANSWER: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT;
const SHORT_CODE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT;
const SHORT_CODE_ANSWER: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;

/// What the host did with an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Done {
    status: cpb_status,
    /// Its log names `CPB_CHECK_CAPACITY`.
    names_the_capacity: bool,
    /// It sent a message that begins an exchange.
    answers: bool,
}

/// The host has no room for another new device.
const TURNED_AWAY: Done = Done { status: cpb_status::CPB_STATUS_DISCARDED, names_the_capacity: true, answers: false };
const ANSWERED: Done = Done { status: cpb_status::CPB_STATUS_OK, names_the_capacity: false, answers: true };

fn host_with_one_place(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Group, Failure> {
    let mut config = DeviceConfig::new(suite);
    config.limits.max_admission_requests = ONE_ADMISSION_REQUEST;
    hosted_group_with(world, test, config)
}

/// A new device begins with a code that the host issued: its announcement, which has not reached the host.
fn announces_itself(world: &mut World, test: &str, group: &Group, name: &str) -> Result<Envelope, Failure> {
    let device = new_device(world, test, name, group.suite)?;
    let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
    let begun = world.start_bootstrapping(device, &code.code, name.as_bytes())?;
    step_ok(world, test, "api.md 7.2, format 8.2", begun)?;
    let announcement = first_of_kind(world.take_in_flight(), ANNOUNCEMENT);
    announcement.ok_or_else(|| Failure::from(format!("{name} sent no new device announcement")))
}

/// The host is given `announcement`; what it sends stays in flight.
fn given(world: &mut World, host: usize, announcement: &Envelope) -> Result<Done, Failure> {
    let mark = world.mark();
    let participant = Participant::Device(host);
    let status = world.inject(participant, &announcement.from_address, announcement.bytes.clone())?.status;
    let names_the_capacity =
        world.logs_since(participant, mark).iter().any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY);
    let answers = sent_kinds(world, host, mark).iter().any(|kind| [ANSWER, SHORT_CODE_ANSWER].contains(kind));
    Ok(Done { status, names_the_capacity, answers })
}

/// Two new devices begin at once, each with an open code of a host that has one place left.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_begins_no_more_bootstrappings_than_it_has_places_for() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/places_for_admission_requests.rs::\
                        a_host_begins_no_more_bootstrappings_than_it_has_places_for";
    let mut world = World::new(SEED);
    let mut group = host_with_one_place(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let first = announces_itself(&mut world, TEST, &group, "first")?;
    let second = announces_itself(&mut world, TEST, &group, "second")?;
    let to_the_first = given(&mut world, host, &first)?;
    let to_the_second = given(&mut world, host, &second)?;
    settle_network(&mut world, TEST)?;
    let held = world.admission_requests(host)?.1.len();
    step(
        &world,
        TEST,
        "format 8.5",
        "the host answers the first new device and holds its admission request at the end",
        &format!("{to_the_first:?}; {held} requests held"),
        to_the_first == ANSWERED && held == 1,
    )?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    let later = given(&mut world, host, &second)?;
    let observed = format!("while the first exchange goes on {to_the_second:?}; once the first is admitted {later:?}");
    let claim = required(
        TEST,
        &[],
        "format 8.5; api.md 10, A.6; cpb_core_limits.max_admission_requests",
        "a host with one place left that bootstraps one new device discards the announcement of another, with \
         CPB_CHECK_CAPACITY in the log, and answers it once the group owner has admitted the first",
    );
    let is_right = to_the_second == TURNED_AWAY && later == ANSWERED;
    record(&world, claim, &observed, is_right)?;
    fail_if_any(TEST, SEED, &(!is_right).then_some(observed).into_iter().collect::<Vec<_>>())
}

/// A device begins with a short code, and nothing more comes from it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_silent_exchange_with_a_short_code_gives_its_place_back() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/places_for_admission_requests.rs::\
                        a_silent_exchange_with_a_short_code_gives_its_place_back";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let claim = required(
        TEST,
        &[],
        "format 8.5, 8.6; api.md 10, A.6; cpb_core_limits.max_admission_requests",
        "a host with one place left that answered a ShortCodeAnnouncement discards the announcement of another new \
         device, with CPB_CHECK_CAPACITY in the log, and answers it after the exchange with the short code has been \
         silent for a minute",
    );
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = host_with_one_place(&mut world, TEST, suite)?;
        let host = group.host.device;
        let silent = new_device(&mut world, TEST, "silent device", suite)?;
        let (issued, digits) = world.issue_short_code(silent, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", issued)?;
        let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", entered)?;
        let opened = world.open_short_code_window(silent, SHORT_CODE_WINDOW_SECONDS, b"silent device")?;
        step_ok(&world, TEST, "api.md 7.3, format 8.6", opened)?;
        let begins = first_of_kind(world.take_in_flight(), SHORT_CODE_ANNOUNCEMENT)
            .ok_or("the device with a short code sent no announcement")?;
        let other = announces_itself(&mut world, TEST, &group, "other")?;
        let to_the_silent = given(&mut world, host, &begins)?;
        let _ = world.take_in_flight();
        step(
            &world,
            TEST,
            "format 8.6",
            "the host answers the short code announcement",
            &format!("{suite:?}: {to_the_silent:?}"),
            to_the_silent == ANSWERED,
        )?;
        let at_once = given(&mut world, host, &other)?;
        let time = world.now.saturating_add(milliseconds(SILENT_SECONDS));
        let _ = world.tell_time(host, time)?;
        let _ = world.take_in_flight();
        let after_a_minute = given(&mut world, host, &other)?;
        let observed = format!("{suite:?}: at once {at_once:?}; after {SILENT_SECONDS} s {after_a_minute:?}");
        let is_right = at_once == TURNED_AWAY && after_a_minute == ANSWERED;
        record(&world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
