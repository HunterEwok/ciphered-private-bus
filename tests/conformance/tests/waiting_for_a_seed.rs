// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host that has no random seed of its startup stored yet (api.md 2.5, 5.2). Without a random seed and without
//! random bytes it begins no session, and what waits in its records waits on: once it has the bytes, it begins the
//! session and goes on with what the group owner approved. And a host whose write of the random seed failed asks
//! again when a new device comes, whose announcement it takes once the seed is written.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, rename_group, short_code_digits};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, hosted_group, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::update_owner_key_in_flight;
use cpb_conformance::observe::{holds_record, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::states::snapshot;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::struct_size;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, RecordStore};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_role,
    cpb_status, cpb_store,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5741_4954_5345;
/// The name that the group owner gives the group in the group state that waits.
const NEXT_GROUP_NAME: &[u8] = b"the approved name";
/// The display name that a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// A start without random bytes of the platform.
const NO_RANDOM_INPUT: usize = 0;
/// How often the application starts the session in vain.
const VAIN_STARTS: usize = 2;

const SEED_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
const BOOTSTRAPPED: cpb_event_kind = cpb_event_kind::CPB_EVENT_BOOTSTRAPPED;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;

/// What the group owner approved on the host that the host has not taken yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Approved {
    Nothing,
    AGroupState,
    AnOwnerKeyUpdate,
}

const APPROVED: [Approved; 3] = [Approved::Nothing, Approved::AGroupState, Approved::AnOwnerKeyUpdate];

/// The power of a host fails after the group owner approved something on it and before its application saved the
/// group copy; the records it holds then, without that of its random seed.
fn host_without_a_seed(world: &mut World, test: &str, group: &Group, approved: Approved) -> Result<(), Failure> {
    let host = group.host.device;
    world.left_unconfirmed.push((host, GROUP_COPY));
    match approved {
        Approved::Nothing => {}
        Approved::AGroupState => rename_group(world, test, group, NEXT_GROUP_NAME)?,
        Approved::AnOwnerKeyUpdate => {
            update_owner_key_in_flight(world, test, group)?;
            settle_network(world, test)?;
        }
    }
    let waits = holds_record(world, host, APPROVED_CHANGE);
    step(
        world,
        test,
        "api.md 8.3, 8.4, A.3; format 11.3, 11.4",
        "what the group owner approved on the host is in CPB_RECORD_APPROVED_CHANGE until the group copy is saved",
        &format!("{approved:?}: the host holds the record: {waits}"),
        waits == (approved != Approved::Nothing),
    )?;
    world.lose_power_choosing(host, |_| AfterPowerLoss::Old)?;
    world.left_unconfirmed.clear();
    let mut kept = RecordStore::new();
    let holder = world.devices.get(host).ok_or("no such device")?;
    for (name, held) in holder.store.records().filter(|(name, _)| name.kind != SEED_RECORD.0) {
        kept.put(*name, held.clone());
    }
    Ok(world.restore_records(host, &kept)?)
}

/// What `cpb_core_poll_store` returns now, called on its own.
fn poll_store(world: &mut World, device: usize) -> Result<cpb_status, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let core = holder.core()?;
    let mut store = cpb_store { struct_size: struct_size::<cpb_store>(), ..Default::default() };
    // SAFETY: the core is live and the structure is valid for writing.
    Ok(unsafe { cpb_sys::cpb_core_poll_store(core, &raw mut store) })
}

/// A host whose records hold a change that the group owner approved, and no random seed, starts without random
/// bytes: `cpb_core_start_session` returns `CPB_STATUS_NEEDS_ENTROPY`, however often it is called, asks to store
/// nothing and leaves the snapshot as it was. Once the application gives the bytes, the session begins and the
/// host takes the change.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_without_a_random_seed_keeps_an_approved_change() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/waiting_for_a_seed.rs::a_host_without_a_random_seed_keeps_an_approved_change";
    let mut failed = Vec::new();
    for approved in APPROVED {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        let hosted = state_of(&mut world, host)?;
        host_without_a_seed(&mut world, TEST, &group, approved)?;
        let call = world.prepare_device(host, Start { entropy: NO_RANDOM_INPUT, ..Start::default() })?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let before = snapshot(&mut world, host)?;
        let mark = world.mark();
        let mut vain = Vec::new();
        for _ in 0..VAIN_STARTS {
            let now = world.now;
            let holder = world.devices.get_mut(host).ok_or("no such device")?;
            vain.push((holder.start_session(now)?.status, poll_store(&mut world, host)?));
        }
        let settled = world.settle(participant);
        let after = snapshot(&mut world, host)?;
        let gave = world.stores_asked_since(participant, mark).len() + world.events_since(participant, mark).len();
        let bytes = world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
        let holder = world.devices.get_mut(host).ok_or("no such device")?;
        let taken = holder.add_entropy(&bytes)?.status;
        let started = world.start_session(host)?.status;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, host)?;
        let is_in_force = match approved {
            Approved::Nothing => (state.epoch, state.group_state_number) == (hosted.epoch, hosted.group_state_number),
            Approved::AGroupState => state.group_state_number == hosted.group_state_number.saturating_add(1),
            Approved::AnOwnerKeyUpdate => state.epoch == hosted.epoch.saturating_add(1),
        };
        let claim = required(
            TEST,
            &[],
            "api.md 2.5, 3.1, 5.3, 8.3, A.4; format 11.3, 11.4",
            "cpb_core_start_session of a host that holds no random seed and was given no random bytes returns \
             CPB_STATUS_NEEDS_ENTROPY, cpb_core_poll_store then returns CPB_STATUS_EMPTY, and the snapshot stays that \
             of a device outside a group; once the bytes are given cpb_core_start_session returns CPB_STATUS_OK and \
             the host takes what the group owner approved",
        );
        let observed = format!(
            "{approved:?}: starts in vain and polls after them {vain:?}; settled {settled:?}, {gave} store requests \
             and events; snapshot unchanged: {}, role to peer count {:?}, then {:?}; bytes {taken:?}, start {started:?}; role {:?}, epoch {}, group state \
             {}, ready {}; before: epoch {}, group state {}",
            before == after,
            before.state,
            after.state,
            state.role,
            state.epoch,
            state.group_state_number,
            state.ready,
            hosted.epoch,
            hosted.group_state_number
        );
        let is_vain = |(start, poll): &(cpb_status, cpb_status)| {
            (*start, *poll) == (cpb_status::CPB_STATUS_NEEDS_ENTROPY, cpb_status::CPB_STATUS_EMPTY)
        };
        let held = vain.iter().all(is_vain)
            && settled.is_ok()
            && gave == 0
            && before == after
            && started == cpb_status::CPB_STATUS_OK
            && state.role == cpb_role::CPB_ROLE_HOST
            && is_in_force;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// By which code the new device comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    OfTheHost,
    OfTheNewDevice,
    Short,
}

/// Which write of the random seed failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailedAt {
    /// That of the first session of a startup: the host has had no random value in it.
    AStartup,
    /// That of a later session.
    ALaterSession,
}

/// The write of the random seed of `host` fails, at a startup or at a later session.
fn seed_not_written(world: &mut World, test: &str, host: usize, failed_at: FailedAt) -> Result<(), Failure> {
    world.fails_at_write.push((host, SEED_RECORD));
    let mark = world.mark();
    let call = if failed_at == FailedAt::AStartup {
        world.lose_power(host)?;
        world.start_device(host, Start::default())?
    } else {
        world.start_session(host)?
    };
    let writes = world.writes_since(Participant::Device(host), mark);
    world.fails_at_write.clear();
    step_ok(world, test, "api.md 3.1", call)?;
    step(
        world,
        test,
        "api.md 3.1, 5.2",
        "cpb_core_start_session asks to write the boot count and the random seed",
        &format!("{failed_at:?}: writes carried out {writes:?}"),
        writes == [false],
    )
}

/// The first announcement of a new device that comes with a code of `kind`; nobody was given it yet. A code that
/// the host has to hold before is made `before` the host's write fails, one that it may take later after it.
fn announcement_after_a_failed_write(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    (kind, failed_at): (Code, FailedAt),
) -> Result<Envelope, Failure> {
    let mut code = Vec::new();
    let mut digits = String::new();
    match kind {
        Code::OfTheHost => {
            let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            step_ok(world, test, "api.md 7.2", call)?;
            code = issued.code;
        }
        Code::OfTheNewDevice => {
            let (call, issued) = world.issue_device_bootstrapping_code(device)?;
            step_ok(world, test, "api.md 7.2", call)?;
            code = issued;
        }
        Code::Short => {
            let (call, issued) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
            step_ok(world, test, "api.md 7.3", call)?;
            digits = issued;
        }
    }
    seed_not_written(world, test, host, failed_at)?;
    let _ = world.take_in_flight();
    let mark = world.mark();
    let (accepted, begun) = match kind {
        Code::OfTheHost => (None, world.start_bootstrapping(device, &code, PROPOSED_NAME)?),
        Code::OfTheNewDevice => {
            let (accepted, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
            (Some(accepted), world.start_bootstrapping(device, &code, PROPOSED_NAME)?)
        }
        Code::Short => {
            let (accepted, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
            (Some(accepted), world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?)
        }
    };
    if let Some(accepted) = accepted {
        step_ok(world, test, "api.md 7.2, 7.3", accepted)?;
    }
    step_ok(world, test, "api.md 7.2, 7.3", begun)?;
    let sent = world.sent_since(Participant::Device(device), mark).first().map(|envelope| (*envelope).clone());
    let _ = world.take_in_flight();
    sent.ok_or_else(|| Failure::from("the new device sent no announcement"))
}

/// One new device that comes to a host whose random seed was not written; what was seen, and whether it went as
/// the text says.
fn comes_after_a_failed_write(
    test: &str,
    suite: cpb_cipher_suite,
    kind: Code,
    failed_at: FailedAt,
) -> Result<(World, String, bool), Failure> {
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, test, suite)?;
    let host = group.host.device;
    let device = new_device(&mut world, test, "new device", suite)?;
    let announcement = announcement_after_a_failed_write(&mut world, test, (host, device), (kind, failed_at))?;
    let participant = Participant::Device(host);
    let mark = world.mark();
    let first = world.inject(participant, &announcement.from_address, announcement.bytes.clone())?.status;
    settle_network(&mut world, test)?;
    // In a later session the host has random values, and api.md 5.2 names the call that brings the write again.
    let started = if failed_at == FailedAt::ALaterSession { Some(world.start_session(host)?.status) } else { None };
    settle_network(&mut world, test)?;
    let asked = world.stores_asked_since(participant, mark).iter().any(|(name, _)| name.kind == SEED_RECORD.0);
    let writes = world.writes_since(participant, mark);
    // The host keeps no message that it had no random values for: the application gives it again.
    let again = if reported_kind(&world, device, mark, BOOTSTRAPPED) {
        None
    } else {
        Some(world.inject(participant, &announcement.from_address, announcement.bytes)?.status)
    };
    settle_network(&mut world, test)?;
    let is_bootstrapped = reported_kind(&world, device, mark, BOOTSTRAPPED);
    let admitted = if is_bootstrapped { admit_held_devices(&mut world, test, &mut group)?.len() } else { 0 };
    let observed = format!(
        "{suite:?}, {kind:?}, the write failed at {failed_at:?}: the announcement {first:?}, a new session \
         {started:?}, asked for the write again: {asked}, written {writes:?}; the announcement given again {again:?}; \
         bootstrapped {is_bootstrapped}, {admitted} admitted"
    );
    let is_told = failed_at == FailedAt::ALaterSession || first == cpb_status::CPB_STATUS_SEED_NOT_STORED;
    Ok((world, observed, is_told && asked && writes == [true] && is_bootstrapped && admitted == 1))
}

/// Runs `comes_after_a_failed_write` for every cipher suite and every kind of code in `kinds`.
fn new_devices_come(
    test: &str,
    claim: cpb_conformance::Claim<'_>,
    failed_at: FailedAt,
    kinds: &[Code],
) -> Result<(), Failure> {
    let suites = supported_suites();
    require_suites(test, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let has_short_code = short_code_digits(suite) > 0;
        for kind in kinds.iter().copied().filter(|kind| has_short_code || *kind != Code::Short) {
            let (world, observed, held) = comes_after_a_failed_write(test, suite, kind, failed_at)?;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(test, SEED, &failed)
}

/// The write of the random seed of a host failed at its startup, and the announcement of a new device comes: the
/// host needs random values for the answer, returns `CPB_STATUS_SEED_NOT_STORED` and asks to write the record again;
/// once it is written, it takes the announcement, and the new device gets into the group. A code that the host
/// itself issued is gone with its power, so none is tried here.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_brings_the_failed_write_of_the_seed_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/waiting_for_a_seed.rs::a_new_device_brings_the_failed_write_of_the_seed_again";
    let claim = required(
        TEST,
        &[],
        "api.md 2.5, 5.2, 7.2, 7.3; format C.3",
        "cpb_core_receive of the announcement of a new device on a host whose write of \
         CPB_RECORD_BOOT_COUNT_AND_SEED failed at its startup returns CPB_STATUS_SEED_NOT_STORED, and \
         cpb_core_poll_store gives the write of that record again; once it is confirmed the same announcement is \
         taken, and the new device is bootstrapped and admitted",
    );
    new_devices_come(TEST, claim, FailedAt::AStartup, &[Code::OfTheNewDevice, Code::Short])
}

/// The write of the record failed at a later session, which stays unannounced, and the announcement of a new device
/// comes. Whatever the host makes of it, it loses neither the device nor the code: once the application starts the
/// session again and the record is written, the announcement given again gets its answer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_is_not_lost_in_a_session_that_waits_for_its_record() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/waiting_for_a_seed.rs::\
         a_new_device_is_not_lost_in_a_session_that_waits_for_its_record";
    let claim = required(
        TEST,
        &[],
        "api.md 5.2, 7.2, 7.3; format 8.2, C.3",
        "a new device whose announcement comes to a host while the record of a later session is not written is \
         bootstrapped and admitted once cpb_core_start_session has brought the write again, it is confirmed, and the \
         announcement is given again",
    );
    new_devices_come(TEST, claim, FailedAt::ALaterSession, &[Code::OfTheHost, Code::OfTheNewDevice, Code::Short])
}
