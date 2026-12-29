// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new short bootstrapping code after a spent one in cipher suite 0x0005 (format 8.6; api.md 5.2, 7.3, A.3). The
//! new device writes a new registration and ends the count of the spent code. When the request for the count fails,
//! or the power fails between the two, the count of the spent code is no count of the new one: a window opens and
//! an honest host bootstraps the device. And a registration of the spent code serves no attempt more.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::SHORT_CODE_WINDOW_SECONDS;
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, hosted_group, new_device, settle_network, step_ok,
};
use cpb_conformance::observe::{reported_kind, required, supported_suites};
use cpb_conformance::short_codes::{
    SESPAKE_SUITE, SHORT_CODE_RECORDS, failed_attempts_in_a_window, short_code_records,
};
use cpb_conformance::{Failure, fail_if_any, record, skip};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Record};
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_event_kind,
    cpb_record_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5350_454E_545F;
const REGISTRATION: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION;
/// The failed attempts of a window, one fewer than close it.
const OF_A_WINDOW: u32 = CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW - 1;
/// The windows whose failed attempts spend a code.
const WINDOWS: u32 = CPB_MAX_SHORT_CODE_FAILURES / OF_A_WINDOW;

/// What becomes of the requests of the device when it issues the new code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Requests {
    /// All are carried out.
    CarriedOut,
    /// Those for a record of this kind fail, and the application opens a window next.
    Fail(cpb_record_kind),
    /// Those for a record of this kind fail, the application tells the time once it can write again, and opens a
    /// window.
    FailUntilTheTimeIsTold(cpb_record_kind),
    /// Those for a record of this kind fail, and the power fails after them.
    FailThenPower(cpb_record_kind),
    /// The power fails once so many of them are confirmed, one after another; what it left of the next one.
    Power(usize, AfterPowerLoss),
}

/// No more requests than these can come: a deletion and a write of each of the two records.
const MOST_REQUESTS: usize = 4;

/// Every way in which the requests can go.
fn every_way() -> Vec<Requests> {
    let mut ways = vec![Requests::CarriedOut];
    for kind in SHORT_CODE_RECORDS {
        ways.extend([Requests::Fail(kind), Requests::FailUntilTheTimeIsTold(kind), Requests::FailThenPower(kind)]);
    }
    let cuts = 0..MOST_REQUESTS;
    ways.extend(cuts.flat_map(|carried_out| {
        [AfterPowerLoss::Old, AfterPowerLoss::New].map(|left| Requests::Power(carried_out, left))
    }));
    ways
}

/// Whether the registration of the spent code is still there when the new one is issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpentRegistration {
    Deleted,
    Kept,
}

/// A new device beside a host.
struct Subject {
    world: World,
    group: Group,
    device: usize,
}

/// A new code, and what became of its records until the device started again, if its power failed.
struct Issued {
    digits: String,
    /// Whether the new registration was stored, though the device may have deleted it since.
    was_stored: bool,
    /// The records of short codes that the device held then.
    records: Vec<cpb_record_kind>,
}

/// Whether the write of a registration was carried out since `mark`.
fn wrote_a_registration(world: &World, device: usize, mark: usize) -> bool {
    let of_the_device = || {
        let entries = world.history.iter().skip(mark);
        entries.filter(|entry| entry.participant == Participant::Device(device)).map(|entry| &entry.happening)
    };
    let asked: Vec<u32> = of_the_device()
        .filter_map(|happening| match happening {
            Happening::StoreAsked { store_id, name, record: Some(_) } if name.kind == REGISTRATION.0 => Some(*store_id),
            _ => None,
        })
        .collect();
    of_the_device()
        .any(|happening| matches!(happening, Happening::Stored { store_id, written: true } if asked.contains(store_id)))
}

/// The registration that a device holds.
fn registration_of(world: &World, device: usize) -> Option<Record> {
    let holder = world.devices.get(device)?;
    holder.store.records().find(|(name, _)| name.kind == REGISTRATION.0).map(|(_, held)| held.clone())
}

impl Subject {
    /// A new device whose short code is spent.
    fn with_a_spent_code(test: &str, spent: SpentRegistration) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, test, SESPAKE_SUITE)?;
        let device = new_device(&mut world, test, "new device", SESPAKE_SUITE)?;
        if spent == SpentRegistration::Kept {
            world.kept_at_deletion.push((device, REGISTRATION));
        }
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, test, "api.md 7.3", call)?;
        for window in 1..=WINDOWS {
            let _ = failed_attempts_in_a_window(&mut world, test, (group.host.device, device), &digits, OF_A_WINDOW)?;
            if window < WINDOWS {
                let call = world.close_short_code_window(device)?;
                step_ok(&world, test, "api.md 7.3", call)?;
            }
        }
        let _ = world.take_in_flight();
        Ok(Self { world, group, device })
    }

    /// The device issues a new code, and its requests go as `requests` says.
    fn issue(&mut self, test: &str, requests: Requests) -> Result<Issued, Failure> {
        let Self { world, device, .. } = self;
        let device = *device;
        let of_the_spent = registration_of(world, device);
        let mark = world.mark();
        match requests {
            Requests::CarriedOut => {}
            Requests::Fail(kind) | Requests::FailUntilTheTimeIsTold(kind) | Requests::FailThenPower(kind) => {
                world.fails_at_write.push((device, kind));
                world.kept_at_deletion.push((device, kind));
            }
            Requests::Power(..) => world.stores_held.push(device),
        }
        let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(world, test, "api.md 7.3", call)?;
        if let Requests::Power(carried_out, _) = requests {
            for _ in 0..carried_out {
                let holder = world.devices.get(device).ok_or("no such device")?;
                let Some(first) = holder.store.pending().first().map(|pending| pending.store_id) else { break };
                world.answer_picked_stores(device, |pending| pending.store_id == first)?;
            }
        }
        world.fails_at_write.clear();
        world.kept_at_deletion.clear();
        world.stores_held.clear();
        match requests {
            Requests::CarriedOut | Requests::Fail(_) => {}
            Requests::FailUntilTheTimeIsTold(_) => {
                let call = world.tell_time(device, world.now)?;
                step_ok(world, test, "api.md 5.2", call)?;
            }
            Requests::FailThenPower(_) => world.lose_power(device)?,
            Requests::Power(_, left) => world.lose_power_choosing(device, |_| left)?,
        }
        // What the storage holds now is what the power loss left: a start may change it.
        let left = registration_of(world, device);
        let was_stored = wrote_a_registration(world, device, mark) || (left.is_some() && left != of_the_spent);
        let records = short_code_records(world, device);
        if matches!(requests, Requests::FailThenPower(_) | Requests::Power(..)) {
            let call = world.start_device(device, Start::default())?;
            step_ok(world, test, "api.md 3.1", call)?;
        }
        Ok(Issued { digits, was_stored, records })
    }

    /// A person types `digits` on the host and opens a window on the device: what the call for the window returned,
    /// and whether the group owner admitted the device.
    fn gets_in(&mut self, test: &str, digits: &str) -> Result<(cpb_status, bool), Failure> {
        let Self { world, group, device } = self;
        let (call, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, digits)?;
        step_ok(world, test, "api.md 7.3", call)?;
        let mark = world.mark();
        let opened = world.open_short_code_window(*device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?.status;
        settle_network(world, test)?;
        let is_bootstrapped = reported_kind(world, *device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        Ok((opened, is_bootstrapped && admit_held_devices(world, test, group)?.len() == 1))
    }
}

/// One way in which a new device replaces its spent code; what was seen, and whether it went as the text says.
fn replaces_its_code(
    test: &str,
    spent: SpentRegistration,
    requests: Requests,
) -> Result<(World, String, bool), Failure> {
    let mut subject = Subject::with_a_spent_code(test, spent)?;
    let device = subject.device;
    let Issued { mut digits, was_stored, records } = subject.issue(test, requests)?;
    // Once the time was told, the failed request came again; a power loss before the registration ends the code.
    let has_to_work = was_stored || matches!(requests, Requests::FailUntilTheTimeIsTold(_));
    let mut is_spent_for_good = true;
    if !has_to_work {
        let mark = subject.world.mark();
        let opened = subject.world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        is_spent_for_good = !opened.is_ok() && subject.world.sent_since(Participant::Device(device), mark).is_empty();
        let (call, next) = subject.world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&subject.world, test, "api.md 7.3", call)?;
        digits = next;
    }
    let (opened, got_in) = subject.gets_in(test, &digits)?;
    let observed = format!(
        "the registration of the spent code {spent:?}; {requests:?}: then records {records:?}, the new registration \
         was stored: {was_stored}; without it no window for the spent code: {is_spent_for_good}; window for the {} \
         code {opened:?}, bootstrapped and admitted: {got_in}",
        if has_to_work { "new" } else { "next" }
    );
    Ok((subject.world, observed, is_spent_for_good && opened == cpb_status::CPB_STATUS_OK && got_in))
}

/// A new device whose short code is spent issues a new one, and each of its requests fails or is cut off by a
/// power loss. A device whose new registration was stored, or that can write again, gets in with the new code; one
/// that never stored it opens no window, whatever it holds of the spent code, and gets in with the next code it issues.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_code_is_not_spent_by_the_count_of_the_one_before() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_codes_after_spent_ones.rs::a_new_code_is_not_spent_by_the_count_of_the_one_before";
    if !supported_suites().contains(&SESPAKE_SUITE) {
        return skip(
            SEED,
            TEST,
            "format 4.11, 8.6",
            "cipher suite 0x0005, the one suite that spends a short code after its failed attempts in all",
            "the build of the library does not support cipher suite 0x0005",
        );
    }
    let claim = required(
        TEST,
        &[],
        "format 8.6; api.md 5.2, 7.3, A.3",
        "a new device that issues a short code after a spent one can use it as soon as its new registration is \
         stored, also when a request for the count of the spent code failed or a power loss came before it, and once \
         a failed request came again at cpb_core_handle_timeout: a window opens and an honest host bootstraps the \
         device; a device without the new registration opens no window until it issues another code, with which it \
         is bootstrapped",
    );
    let mut failed = Vec::new();
    for spent in [SpentRegistration::Deleted, SpentRegistration::Kept] {
        for requests in every_way() {
            let (world, observed, held) = replaces_its_code(TEST, spent, requests)?;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
