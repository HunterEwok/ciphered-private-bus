// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host knows of the admission requests it holds after it starts from its records (api.md 5.2, 7.2, 8.3; format
//! 8.5). Its application may have lost its memory with it, so the host reports `CPB_EVENT_ADMISSION_REQUEST_HELD` of
//! each of them after every start. A refusal is in force once the record of the request is deleted: until then no
//! other request takes its code number, and a host that starts from the record holds the request and reports it again.
//! Of two records with one code number, the earlier is of a device that was refused: the number never names that one.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;

use cpb_conformance::captured::{Captured, CapturedDevice, bytes_of};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, restart, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::core_commands::short_code_of;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, bootstrap_with_host_code, hosted_group, new_device, settle_network, step, step_ok,
};
use cpb_conformance::json;
use cpb_conformance::observe::{required, sent_by_device};
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::{AfterPowerLoss, Record, RecordName};
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_5155_4553_5453;
const KIND: cpb_record_kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
/// The display names that the new devices propose.
const NAMES: [&str; 2] = ["first device", "other device"];
/// How many times the other device announces itself: a host with two short codes open may try either first.
const ANNOUNCEMENTS: usize = 2;

/// How often the host reported each device whose admission request it holds since `mark`.
fn reports_since(world: &World, host: usize, mark: usize) -> BTreeMap<Vec<u8>, usize> {
    let mut reports = BTreeMap::new();
    for event in world.events_since(Participant::Device(host), mark) {
        if event.kind != cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD {
            continue;
        }
        if let EventDetail::Bootstrapping { device, .. } = &event.detail {
            let count: &mut usize = reports.entry(device.clone()).or_default();
            *count = count.saturating_add(1);
        }
    }
    reports
}

/// The records of admission requests that the application of the host holds.
fn records_of_requests(world: &World, host: usize) -> Vec<(RecordName, Record)> {
    world.devices.get(host).map_or_else(Vec::new, |holder| {
        let records = holder.store.records().filter(|(name, _)| name.kind == KIND.0);
        records.map(|(name, record)| (*name, record.clone())).collect()
    })
}

/// When the host loses its power.
#[derive(Clone, Copy, Debug)]
enum Restarts {
    /// Its application has taken the event of every request.
    OnceTheyAreReported,
    /// The records are written, and the application has taken no event yet.
    BeforeTheyAreReported,
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_reports_each_request_it_holds_after_every_start() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/admission_requests_after_restarts.rs::\
                        a_host_reports_each_request_it_holds_after_every_start";
    let suite = run_suite(TEST)?;
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, 8.3, A.5; format 8.5",
        "after each start a host reports CPB_EVENT_ADMISSION_REQUEST_HELD once of every admission request it holds, \
         whether or not it reported them before",
    );
    let mut failed = Vec::new();
    for restarts in [Restarts::OnceTheyAreReported, Restarts::BeforeTheyAreReported] {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        for name in NAMES {
            let device = new_device(&mut world, TEST, name, suite)?;
            if matches!(restarts, Restarts::OnceTheyAreReported) {
                bootstrap_with_host_code(&mut world, TEST, &group, device, name.as_bytes())?;
                continue;
            }
            let (issued, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            step_ok(&world, TEST, "api.md 7.2", issued)?;
            world.devices.get_mut(host).ok_or("no such device")?.leaves_events = true;
            let begun = world.start_bootstrapping(device, &code.code, name.as_bytes())?;
            step_ok(&world, TEST, "api.md 7.2", begun)?;
            settle_network(&mut world, TEST)?;
        }
        let records = records_of_requests(&world, host).len();
        step(
            &world,
            TEST,
            "format 8.5",
            "the application holds the record of each admission request",
            &format!("{restarts:?}: {records} records"),
            records == NAMES.len(),
        )?;
        for start in ["first", "second"] {
            world.lose_power(host)?;
            world.devices.get_mut(host).ok_or("no such device")?.leaves_events = false;
            let mark = world.mark();
            let call = world.start_device(host, Start::default())?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
            settle_network(&mut world, TEST)?;
            let reports = reports_since(&world, host, mark);
            let held = world.admission_requests(host)?.1;
            let counts: Vec<usize> =
                held.iter().map(|request| reports.get(&request.device).copied().unwrap_or(0)).collect();
            let observed = format!("{restarts:?}, {start} start: {} requests held, reported {counts:?}", held.len());
            let is_right = counts == [1; NAMES.len()] && reports.len() == NAMES.len();
            record(&world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Why the record of a request that the group owner refused is still there.
#[derive(Clone, Copy, Debug)]
enum Stays {
    /// Its deletion failed.
    SinceTheDeletionFails,
    /// The host lost its power before its deletion.
    SinceThePowerIsLost,
}

/// What a host does with the code number of a request, and with the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Number {
    /// What `cpb_core_accept_bootstrapping_code` returns for a code with that number.
    accepts: cpb_status,
    /// How many requests the host shows.
    shown: usize,
}

fn number_of(world: &mut World, host: usize, code: &[u8]) -> Result<Number, Failure> {
    let accepts = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, code)?.0.status;
    Ok(Number { accepts, shown: world.admission_requests(host)?.1.len() })
}

/// A new device came with a code of its own, and the group owner refuses it, but the record of its request stays.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refusal_is_in_force_once_the_record_is_deleted() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/admission_requests_after_restarts.rs::\
                        a_refusal_is_in_force_once_the_record_is_deleted";
    const REFUSED: cpb_status = cpb_status::CPB_STATUS_INVALID_ARGUMENT;
    let suite = run_suite(TEST)?;
    let claim = required(
        TEST,
        &[],
        "api.md 5.2, 7.2, 8.3, A.4; format 8.5",
        "the host shows a refused request no more; until its record is deleted, no code with its number is accepted, \
         and a host that starts from that record shows the request and reports it again; refused once more, with its \
         record deleted, it leaves the number free",
    );
    let mut failed = Vec::new();
    for stays in [Stays::SinceTheDeletionFails, Stays::SinceThePowerIsLost] {
        let mut world = World::new(SEED);
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let device = new_device(&mut world, TEST, "device with its own code", suite)?;
        let (issued, code) = world.issue_device_bootstrapping_code(device)?;
        step_ok(&world, TEST, "api.md 7.2, format 8.1", issued)?;
        let (accepted, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
        step_ok(&world, TEST, "api.md 7.2, format 8.1", accepted)?;
        let begun = world.start_bootstrapping(device, &code, b"device with its own code")?;
        step_ok(&world, TEST, "api.md 7.2, format 8.2", begun)?;
        settle_network(&mut world, TEST)?;
        let requests = world.admission_requests(host)?.1;
        let [request] = requests.as_slice() else {
            return Err(Failure::from(format!("the host holds {} admission requests", requests.len())));
        };
        match stays {
            Stays::SinceTheDeletionFails => world.kept_at_deletion.push((host, KIND)),
            Stays::SinceThePowerIsLost => world.stores_held.push(host),
        }
        let dropped = world.drop_admission_request(host, &request.code_number)?;
        step_ok(&world, TEST, "api.md 8.3", dropped)?;
        let refused = number_of(&mut world, host, &code)?;
        world.lose_power_choosing(host, |_| AfterPowerLoss::Old)?;
        world.stores_held.clear();
        world.kept_at_deletion.clear();
        let mark = world.mark();
        let call = world.start_device(host, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let reports = reports_since(&world, host, mark).get(&request.device).copied().unwrap_or(0);
        let started = number_of(&mut world, host, &code)?;
        let dropped = world.drop_admission_request(host, &request.code_number)?.status;
        settle_network(&mut world, TEST)?;
        let deleted = number_of(&mut world, host, &code)?;
        let observed = format!(
            "{stays:?}: refused {refused:?}; started again {started:?}, reported {reports}; refused again {dropped:?}, \
             {deleted:?}"
        );
        let held = refused == Number { accepts: REFUSED, shown: 0 }
            && started == Number { accepts: REFUSED, shown: 1 }
            && reports == 1
            && dropped == cpb_status::CPB_STATUS_OK
            && deleted == Number { accepts: cpb_status::CPB_STATUS_OK, shown: 0 };
        record(&world, claim, &observed, held)?;
        failed.extend((!held).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How the application comes to hold the record of a refused request beside that of a later one.
#[derive(Clone, Copy, Debug)]
enum Remains {
    /// The deletion of the first one failed, and then the other device came.
    TheDeletionFailed,
    /// The other device came after the deletion, and the application gives the deleted record back with the others.
    TheRecordIsBack,
}

/// Two new devices whose short codes have one salt.
struct OneSalt {
    world: World,
    captured: Captured,
    group: Group,
    first: usize,
}

impl OneSalt {
    /// The first device comes with its short code.
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, test, suite)?;
        let [name, _] = NAMES;
        let first = new_device(&mut world, test, name, suite)?;
        let (issued, digits) = world.issue_short_code(first, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, test, "api.md 7.3, format 8.6", issued)?;
        let (entered, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, &digits)?;
        step_ok(&world, test, "api.md 7.3, format 8.6", entered)?;
        let opened = world.open_short_code_window(first, SHORT_CODE_WINDOW_SECONDS, name.as_bytes())?;
        step_ok(&world, test, "api.md 7.3, format 8.6", opened)?;
        settle_network(&mut world, test)?;
        Ok(Self { world, captured, group, first })
    }

    /// The other device, whose short code is typed on the host too, announces itself with the salt that the first one
    /// sent in the clear.
    fn other_comes(&mut self, test: &str) -> Result<CapturedDevice, Failure> {
        let Self { world, captured, group, first } = self;
        let [_, name] = NAMES;
        let other = captured.add(world, name, group.suite)?;
        let sent = sent_by_device(world, *first, cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT);
        let announcement = sent.first().ok_or("the first device sent no short code announcement")?;
        let salt = bytes_of(&captured.read(world, &other, &announcement.bytes)?.value, "pbkdf_salt")?;
        let length = usize::try_from(short_code_digits(group.suite)).map_err(|_| "digits beyond a size")?;
        let digits = short_code_of(length);
        let (entered, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, &digits)?;
        step_ok(world, test, "api.md 7.3, format 8.6", entered)?;
        for _ in 0..ANNOUNCEMENTS {
            let fields = [
                ("digits", json::hex(digits.as_bytes())),
                ("proposed_name", json::hex(name.as_bytes())),
                ("pbkdf_salt", json::hex(&salt)),
            ];
            captured.command(world, &other, "announce_short_code", fields)?;
            settle_network(world, test)?;
        }
        Ok(other)
    }

    /// The application gives the host the record `deleted` with the others, in a place that none of them has.
    fn gives_back(&mut self, deleted: Record) -> Result<(), Failure> {
        let host = self.group.host.device;
        let taken = records_of_requests(&self.world, host).iter().map(|(name, _)| name.index).max();
        let index = taken.map_or(0, |index| index.saturating_add(1));
        let store = &mut self.world.devices.get_mut(host).ok_or("no such device")?.store;
        store.put(RecordName { kind: KIND.0, index }, deleted);
        Ok(())
    }
}

/// A device that came with a short code was refused, and another came with a code of the same salt, and so of the same
/// code number. The host starts from the records of both.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_code_number_never_names_the_refused_one_of_two_devices() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/admission_requests_after_restarts.rs::\
                        a_code_number_never_names_the_refused_one_of_two_devices";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let claim = required(
        TEST,
        &[],
        "api.md 5.2, 8.3, A.1; format 8.5, 8.6",
        "a host that starts from the records of two admission requests with one code number holds the later one or \
         none: cpb_core_draft_add_member with the number adds no line of the device that the group owner refused; \
         while the record of a refused request is not deleted, the host takes no other one with its number",
    );
    let mut failed = Vec::new();
    for (suite, remains) in suites
        .into_iter()
        .flat_map(|suite| [Remains::TheDeletionFailed, Remains::TheRecordIsBack].map(|remains| (suite, remains)))
    {
        let mut scene = OneSalt::new(TEST, suite)?;
        let host = scene.group.host.device;
        let requests = scene.world.admission_requests(host)?.1;
        let records = records_of_requests(&scene.world, host);
        let ([request], [(_, kept)]) = (requests.as_slice(), records.as_slice()) else {
            return Err(Failure::from(format!("the host holds {} admission requests", requests.len())));
        };
        if matches!(remains, Remains::TheDeletionFailed) {
            scene.world.kept_at_deletion.push((host, KIND));
        }
        let dropped = scene.world.drop_admission_request(host, &request.code_number)?;
        step_ok(&scene.world, TEST, "api.md 8.3", dropped)?;
        let _ = scene.other_comes(TEST)?;
        scene.world.kept_at_deletion.clear();
        if matches!(remains, Remains::TheRecordIsBack) {
            scene.gives_back(kept.clone())?;
            let records = records_of_requests(&scene.world, host).len();
            let expected = "the host took the request of the other device once that of the first was deleted";
            step(&scene.world, TEST, "format 8.5", expected, &format!("{records} records"), records > 1)?;
        }
        let OneSalt { world, .. } = &mut scene;
        let records = records_of_requests(world, host).len();
        restart(world, TEST, host)?;
        let begun = world.draft_begin(host)?;
        step_ok(world, TEST, "api.md 8.3", begun)?;
        let added = world.draft_add_member(host, Some(&request.code_number), b"named by its number")?.0.status;
        let adds_the_refused = world.draft_find_member(host, &request.device)?.0.is_ok();
        let observed = format!(
            "{suite:?}, {remains:?}: started from {records} records; cpb_core_draft_add_member {added:?}, a line of \
             the refused device {adds_the_refused}"
        );
        let held = records == 1 || !adds_the_refused;
        record(world, claim, &observed, held)?;
        failed.extend((!held).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
