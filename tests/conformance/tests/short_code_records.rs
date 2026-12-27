// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The end of the records of a short bootstrapping code (format 8.6, Appendix C.1; api.md 7.3, A.3): a
//! new device keeps the registration of its code and the count of failed attempts for as long as the
//! code can be used. Once it is a new device no more, by whichever way, it deletes both, after what
//! made it so is stored; in suite 0x0005 a spent code ends the registration alone. A deletion that
//! failed or that a power loss interrupted is asked for again after the next startup, and what is left
//! is not used.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, restart, short_code_suites, skip_without_short_code};
use cpb_conformance::core_commands::PROPOSED_NAME;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, approve_held_devices, hosted_group, new_device, settle_network, state_of, step_ok,
};
use cpb_conformance::manage::{give_group_copy, last_group_copy};
use cpb_conformance::observe::{holds_record, names_kind, required, supported_suites};
use cpb_conformance::short_codes::{
    SESPAKE_SUITE, SHORT_CODE_RECORDS, deletions_asked, failed_attempts_in_a_window, short_code_records,
};
use cpb_conformance::{Failure, check, fail_if_any, record, skip};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Record, RecordName, RecordStore};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite,
    cpb_record_kind, cpb_role, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x434F_4445_5245_4353;
const REGISTRATION: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION;
const FAILURES: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES;
/// `StorePolicy::failure_one_in` under which every write and deletion fails, and that under which none does.
const EVERY_REQUEST: u64 = 1;
const NO_REQUEST: u64 = 0;

/// By what a device that holds a short code is a new device no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndOfNewDevice {
    /// It is bootstrapped with its short code.
    ItsCode,
    /// It is bootstrapped with a code of the host.
    AnotherCode,
    /// A group is created on it.
    CreatedGroup,
    /// It takes the group copy of a group.
    GroupCopy,
}

const ENDS: [EndOfNewDevice; 4] =
    [EndOfNewDevice::ItsCode, EndOfNewDevice::AnotherCode, EndOfNewDevice::CreatedGroup, EndOfNewDevice::GroupCopy];

impl EndOfNewDevice {
    /// The role it has then.
    const fn role(self) -> cpb_role {
        match self {
            Self::ItsCode | Self::AnotherCode => cpb_role::CPB_ROLE_NEW_DEVICE,
            Self::CreatedGroup | Self::GroupCopy => cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE,
        }
    }
}

/// A new device beside a host, with a short code of its own.
struct Registered {
    world: World,
    group: Group,
    device: usize,
    digits: String,
}

/// A new device that made a short code, let one attempt with it fail and closed its window: it holds
/// both records of the code still.
fn registered(test: &str, suite: cpb_cipher_suite) -> Result<Registered, Failure> {
    const ONE_ATTEMPT: u32 = 1;
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, "new device", suite)?;
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(&world, test, "api.md 7.3", call)?;
    let _ = failed_attempts_in_a_window(&mut world, test, (group.host.device, device), &digits, ONE_ATTEMPT)?;
    let call = world.close_short_code_window(device)?;
    step_ok(&world, test, "api.md 7.3", call)?;
    let held = short_code_records(&world, device);
    check(
        &world,
        required(
            test,
            &["F-043"],
            "format 8.6; api.md A.3",
            "a window that closes while its code can still be used leaves CPB_RECORD_SHORT_CODE_REGISTRATION and \
             CPB_RECORD_SHORT_CODE_FAILURES as they are",
        ),
        &format!("{suite:?}: records of the code {held:?}"),
        held == SHORT_CODE_RECORDS,
    )?;
    Ok(Registered { world, group, device, digits })
}

impl Registered {
    /// Makes the device a new device no more; the network settles.
    fn end(&mut self, test: &str, end: EndOfNewDevice) -> Result<(), Failure> {
        let Self { world, group, device, digits } = self;
        let (host, device) = (group.host.device, *device);
        match end {
            EndOfNewDevice::ItsCode => {
                let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, digits)?;
                step_ok(world, test, "api.md 7.3", call)?;
                let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
                step_ok(world, test, "api.md 7.3", call)?;
            }
            EndOfNewDevice::AnotherCode => {
                let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
                step_ok(world, test, "api.md 7.2", call)?;
                let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
                step_ok(world, test, "api.md 7.2", call)?;
            }
            EndOfNewDevice::CreatedGroup => {
                const FIRST_KEY: u16 = 0;
                const NEXT_KEY: u16 = 1;
                let owner = world.add_owner("another group owner", group.suite);
                let keys = (world.confirming_key(owner, FIRST_KEY)?, world.confirming_key(owner, NEXT_KEY)?);
                let call = world.create_group(device, group.suite, &keys.0, &keys.1)?;
                step_ok(world, test, "api.md 8.2, format 11.2", call)?;
            }
            EndOfNewDevice::GroupCopy => {
                let copy = last_group_copy(world, group)?;
                give_group_copy(world, test, group, device, &copy)?;
            }
        }
        settle_network(world, test)
    }

    /// The power fails, and what the device asked to write or to delete is not done; then it starts again.
    fn start_with_the_old_records(&mut self, test: &str) -> Result<(), Failure> {
        let Self { world, device, .. } = self;
        let role = state_of(world, *device)?.role;
        world.lose_power_choosing(*device, |_| AfterPowerLoss::Old)?;
        start_again(world, test, *device, role)
    }

    /// Whether the device refuses to open a window and sends nothing.
    fn opens_no_window(&mut self) -> Result<bool, Failure> {
        let mark = self.world.mark();
        let call = self.world.open_short_code_window(self.device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        Ok(!call.is_ok() && self.world.sent_since(Participant::Device(self.device), mark).is_empty())
    }

    /// The deletions the device asks for are done and confirmed.
    fn confirm_deletions(&mut self) -> Result<(), Failure> {
        self.world.left_unconfirmed.clear();
        self.world.answer_held_stores(self.device)?;
        Ok(())
    }
}

/// Starts a device without power from the records it holds; `role` is the role it had.
fn start_again(world: &mut World, test: &str, device: usize, role: cpb_role) -> Result<(), Failure> {
    if role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
        let call = world.prepare_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1, 8.3", call)?;
        let call = world.tell_time(device, world.now)?;
        step_ok(world, test, "api.md 4.2, 8.3", call)?;
    } else {
        let call = world.start_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1", call)?;
    }
    settle_network(world, test)
}

/// A new device holds the registration of its short code as long as the code can be used. Once it is a
/// new device no more, bootstrapped with that code or with another, or as the device on which a group is
/// created or that takes a group copy, it keeps neither the registration nor the count of failed
/// attempts, then, as a group member and after a restart: whoever reads its memory later has nothing to
/// try the digits against (format 8.6, 15, C.1; api.md A.3).
///
/// Requirement: F-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_that_is_new_no_more_keeps_no_record_of_its_short_code() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_code_records.rs::a_device_that_is_new_no_more_keeps_no_record_of_its_short_code";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        for end in ENDS {
            let mut subject = registered(TEST, suite)?;
            let device = subject.device;
            subject.end(TEST, end)?;
            let at_once = short_code_records(&subject.world, device);
            let role = state_of(&mut subject.world, device)?.role;
            let admitted = if end.role() == cpb_role::CPB_ROLE_NEW_DEVICE {
                approve_held_devices(&mut subject.world, TEST, &mut subject.group)?;
                short_code_records(&subject.world, device)
            } else {
                Vec::new()
            };
            restart(&mut subject.world, TEST, device)?;
            let restarted = short_code_records(&subject.world, device);
            let observed = format!(
                "{suite:?}, {end:?}: role {role:?}; records of the code at once {at_once:?}, once admitted \
                 {admitted:?}, after a restart {restarted:?}"
            );
            let is_gone = [&at_once, &admitted, &restarted].iter().all(|records| records.is_empty());
            let expected = "a device with a short code that is bootstrapped with it or with another code, on which a \
                            group is created or that takes a group copy keeps neither \
                            CPB_RECORD_SHORT_CODE_REGISTRATION nor CPB_RECORD_SHORT_CODE_FAILURES: they belong to a \
                            new device";
            let claim = required(TEST, &["F-043"], "format 8.6, 15, C.1; api.md 7.3, A.3", expected);
            if record(&subject.world, claim, &observed, is_gone && role == end.role())? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What kept a deletion from being done.
#[derive(Clone, Copy, Debug)]
enum Undone {
    /// The power failed before it.
    PowerLost,
    /// The application confirmed that it failed.
    Failed,
}

/// A device that is a new device no more asks to delete the registration of its short code, and the power
/// fails first, or the deletion fails. What made it so was stored before, so the device keeps its role;
/// after its next startup it asks for the deletion again, opens no window with what is left, and holds
/// neither record once the deletion is done (format 8.6; api.md 7.3).
///
/// Requirement: F-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_undone_deletion_of_a_short_code_is_asked_for_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_code_records.rs::an_undone_deletion_of_a_short_code_is_asked_for_again";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        for (end, undone) in ENDS.into_iter().flat_map(|end| [Undone::PowerLost, Undone::Failed].map(|how| (end, how)))
        {
            let mut subject = registered(TEST, suite)?;
            let device = subject.device;
            subject.world.left_unconfirmed.push((device, REGISTRATION));
            subject.end(TEST, end)?;
            let asked = deletions_asked(&subject.world, device).contains(&REGISTRATION);
            if matches!(undone, Undone::Failed) {
                subject.world.store_policy.failure_one_in = EVERY_REQUEST;
                subject.world.answer_picked_stores(device, |pending| names_kind(pending, REGISTRATION))?;
                subject.world.store_policy.failure_one_in = NO_REQUEST;
            }
            let role = state_of(&mut subject.world, device)?.role;
            subject.start_with_the_old_records(TEST)?;
            let started = state_of(&mut subject.world, device)?.role;
            let left = holds_record(&subject.world, device, REGISTRATION);
            let asked_again = deletions_asked(&subject.world, device).contains(&REGISTRATION);
            let unused = subject.opens_no_window()?;
            subject.confirm_deletions()?;
            let kept = short_code_records(&subject.world, device);
            let expected = "a device that is a new device no more asks to delete CPB_RECORD_SHORT_CODE_REGISTRATION; \
                            when that is not done it has the same role before and after its next startup, asks for \
                            the deletion again, refuses cpb_core_open_short_code_window and sends nothing, and holds \
                            neither record of the code once the deletion is confirmed";
            let observed = format!(
                "{suite:?}, {end:?}, {undone:?}: asked {asked}; role {role:?}, after the start {started:?}; \
                 registration left {left}, asked again {asked_again}, no window {unused}; kept in the end {kept:?}"
            );
            let same_role = role == end.role() && started == role;
            let held = asked && same_role && left && asked_again && unused && kept.is_empty();
            let claim = required(TEST, &["F-043"], "format 8.6; api.md 5.2, 7.3, A.3", expected);
            if record(&subject.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapped device and a group member are given both records of the short code at a start, as after
/// a deletion that was not done: the device keeps its role, asks to delete both, opens no window with
/// them, and holds neither once that is done (format 8.6; api.md 7.3).
///
/// Requirement: F-043
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn records_of_a_short_code_given_at_a_start_are_not_used() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_code_records.rs::records_of_a_short_code_given_at_a_start_are_not_used";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        for role in [cpb_role::CPB_ROLE_NEW_DEVICE, cpb_role::CPB_ROLE_MEMBER] {
            let mut subject = registered(TEST, suite)?;
            let device = subject.device;
            let given = records_of_the_code(&subject.world, device);
            subject.end(TEST, EndOfNewDevice::ItsCode)?;
            if role == cpb_role::CPB_ROLE_MEMBER {
                approve_held_devices(&mut subject.world, TEST, &mut subject.group)?;
            }
            subject.world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
            let holder = subject.world.devices.get_mut(device).ok_or("no such device")?;
            for (name, given) in given {
                holder.store.put(name, given);
            }
            subject.world.left_unconfirmed.extend(SHORT_CODE_RECORDS.map(|kind| (device, kind)));
            start_again(&mut subject.world, TEST, device, role)?;
            let started = state_of(&mut subject.world, device)?.role;
            let asked = deletions_asked(&subject.world, device);
            let unused = subject.opens_no_window()?;
            subject.confirm_deletions()?;
            let kept = short_code_records(&subject.world, device);
            let expected = "a bootstrapped device or a group member that is given CPB_RECORD_SHORT_CODE_REGISTRATION \
                            and CPB_RECORD_SHORT_CODE_FAILURES at a start keeps its role, asks to delete both, \
                            refuses cpb_core_open_short_code_window and sends nothing, and holds neither once that \
                            is confirmed";
            let observed = format!(
                "{suite:?}, {role:?}: role after the start {started:?}; asked to delete {asked:?}, no window \
                 {unused}; kept in the end {kept:?}"
            );
            let held = started == role && asked == SHORT_CODE_RECORDS && unused && kept.is_empty();
            let claim = required(TEST, &["F-043"], "format 8.6; api.md 7.3, A.3", expected);
            if record(&subject.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The records of the short code a device holds.
fn records_of_the_code(world: &World, device: usize) -> Vec<(RecordName, Record)> {
    let Some(holder) = world.devices.get(device) else { return Vec::new() };
    holder
        .store
        .records()
        .filter(|(name, _)| SHORT_CODE_RECORDS.iter().any(|kind| kind.0 == name.kind))
        .map(|(name, held)| (*name, held.clone()))
        .collect()
}

/// In suite 0x0005 the last failed attempt spends the code: the device asks to delete its registration,
/// and the power fails first. The count was written before the attempt, so the code stays spent: after
/// the start the device asks for the deletion again and opens no window. It keeps the count, also after
/// one more start, until it issues a new code, with which a window opens (format 8.6; api.md 7.3, A.3).
///
/// Requirement: F-044
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_spent_code_stays_spent_when_its_deletion_is_undone() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_code_records.rs::a_spent_code_stays_spent_when_its_deletion_is_undone";
    /// The failed attempts of a window, one fewer than close it.
    const OF_A_WINDOW: u32 = CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW - 1;
    const WINDOWS: u32 = CPB_MAX_SHORT_CODE_FAILURES / OF_A_WINDOW;
    if !supported_suites().contains(&SESPAKE_SUITE) {
        return skip(
            SEED,
            TEST,
            "format 4.11, 8.6",
            "cipher suite 0x0005, the one suite that spends a short code after its failed attempts in all",
            "the build of the library does not support cipher suite 0x0005",
        );
    }
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, SESPAKE_SUITE)?;
    let device = new_device(&mut world, TEST, "new device", SESPAKE_SUITE)?;
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(&world, TEST, "api.md 7.3", call)?;
    world.left_unconfirmed.push((device, REGISTRATION));
    let pair = (group.host.device, device);
    for window in 1..=WINDOWS {
        let _ = failed_attempts_in_a_window(&mut world, TEST, pair, &digits, OF_A_WINDOW)?;
        if window < WINDOWS {
            let call = world.close_short_code_window(device)?;
            step_ok(&world, TEST, "api.md 7.3", call)?;
        }
    }
    let asked = deletions_asked(&world, device);
    let mut subject = Registered { world, group, device, digits };
    subject.start_with_the_old_records(TEST)?;
    let left = short_code_records(&subject.world, device);
    let asked_again = deletions_asked(&subject.world, device);
    let unused = subject.opens_no_window()?;
    subject.confirm_deletions()?;
    let kept = short_code_records(&subject.world, device);
    subject.start_with_the_old_records(TEST)?;
    let started = short_code_records(&subject.world, device);
    let unused = unused && subject.opens_no_window()?;
    let expected = "a device whose code is spent asks to delete CPB_RECORD_SHORT_CODE_REGISTRATION and not \
                    CPB_RECORD_SHORT_CODE_FAILURES; when the power fails first, it asks for the same after its next \
                    startup; before and after the deletion it refuses cpb_core_open_short_code_window and sends \
                    nothing; it keeps CPB_RECORD_SHORT_CODE_FAILURES alone, also after another startup";
    let observed = format!(
        "asked to delete {asked:?}; after the start records {left:?}, asked to delete {asked_again:?}; no window \
         {unused}; kept {kept:?}, after another start {started:?}"
    );
    let held = asked == [REGISTRATION]
        && left == SHORT_CODE_RECORDS
        && asked_again == [REGISTRATION]
        && unused
        && kept == [FAILURES]
        && started == [FAILURES];
    let claim = required(TEST, &["F-044"], "format 8.6; api.md 5.2, 7.3, A.3", expected);
    check(&subject.world, claim, &observed, held)?;
    let world = &mut subject.world;
    let (issued, _) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    let registered = holds_record(world, device, REGISTRATION);
    let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    let claim = required(
        TEST,
        &["F-044"],
        "format 8.6; api.md 7.3",
        "the device issues a new code: it holds CPB_RECORD_SHORT_CODE_REGISTRATION again, and a window opens with \
         CPB_STATUS_OK",
    );
    let observed = format!("new code {:?}, registration held {registered}, window {:?}", issued.status, opened.status);
    check(world, claim, &observed, issued.is_ok() && registered && opened.is_ok())
}

/// The count of failed attempts is no record of a device without a key, which no short code was tried on: given
/// back with the random seed, the registration, both or neither, and without the device key, it makes the call
/// that gives a device its key return `CPB_STATUS_INVALID_RECORD`, and the device has no key and asks for nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_count_of_failed_attempts_without_a_device_key_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/short_code_records.rs::a_count_of_failed_attempts_without_a_device_key_is_refused";
    const SEED_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
    const GIVEN: [&[cpb_record_kind]; 4] =
        [&[FAILURES], &[SEED_RECORD, FAILURES], &[REGISTRATION, FAILURES], &[SEED_RECORD, REGISTRATION, FAILURES]];
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let Registered { mut world, device, .. } = registered(TEST, suite)?;
        let held = world.devices.get(device).ok_or("no such device")?.store.clone();
        for given in GIVEN {
            let mut records = RecordStore::new();
            for (name, bytes) in held.records().filter(|(name, _)| given.iter().any(|kind| kind.0 == name.kind)) {
                records.put(*name, bytes.clone());
            }
            let another = world.add_device("device without a key", DeviceConfig::new(suite));
            world.restore_records(another, &records)?;
            let prepared = world.prepare_device(another, Start::default())?;
            step_ok(&world, TEST, "api.md 3.1, 5.2", prepared)?;
            let core = world.devices.get_mut(another).ok_or("no such device")?;
            let answer = core.generate_device_key(suite)?.status;
            world.settle(Participant::Device(another))?;
            let unchanged = world.devices.get(another).ok_or("no such device")?.store.names() == records.names();
            let claim = required(
                TEST,
                &[],
                "format 8.6; api.md 3.1, 5.2, 7.3, A.3",
                "given CPB_RECORD_SHORT_CODE_FAILURES back and no CPB_RECORD_DEVICE_KEY, \
                 cpb_core_generate_device_key returns CPB_STATUS_INVALID_RECORD and the core asks to store nothing",
            );
            let observed = format!("{suite:?}, given {given:?}: {answer:?}; records unchanged: {unchanged}");
            let refused = answer == cpb_status::CPB_STATUS_INVALID_RECORD && unchanged;
            if record(&world, claim, &observed, refused)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
