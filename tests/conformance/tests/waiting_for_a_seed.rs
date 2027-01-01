// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host that has no random seed of its startup stored yet (api.md 2.5, 5.2). Without a random seed and without
//! random bytes it begins no session, and what waits in its records waits on: once it has the bytes, it begins the
//! session and goes on with what the group owner approved. While the write that its session waits for has failed, it
//! discards the announcements of new devices, until the application starts the session again; while that write
//! waits for its confirmation, it asks for the announcement again.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, rename_group, short_code_digits};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, admit_held_devices, begin_member_sessions, group_with_members, hosted_group,
    new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::update_owner_key_in_flight;
use cpb_conformance::observe::{holds_record, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, send_run_packet,
};
use cpb_conformance::states::{done_in_place_of_a_discard, snapshot};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::struct_size;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, RecordStore};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_record_kind,
    cpb_role, cpb_status, cpb_store,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5741_4954_5345;
/// The name that the group owner gives the group in the group state that waits.
const NEXT_GROUP_NAME: &[u8] = b"the approved name";
/// The display name that a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// A start without random bytes of the platform.
const NO_RANDOM_INPUT: usize = 0;
/// The group member to which the transfers of a device without a session go.
const RECEIVER: usize = 1;
/// How often the application starts the session in vain.
const VAIN_STARTS: usize = 2;

const SEED_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
const BOOTSTRAPPED: cpb_event_kind = cpb_event_kind::CPB_EVENT_BOOTSTRAPPED;
const READY: cpb_event_kind = cpb_event_kind::CPB_EVENT_READY;
const STARTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SESSION_STARTED;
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

/// Whether new devices of `suite` come by such a code.
fn goes_with(suite: cpb_cipher_suite, kind: Code) -> bool {
    kind != Code::Short || short_code_digits(suite) > 0
}

/// The first announcement of a new device that comes with a code of `kind`; nobody was given it yet. `keeps_the_seed`
/// makes the write of the host's random seed fail or wait: a code of the host is issued before it, any other one is
/// accepted after it.
fn announcement_after(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    kind: Code,
    keeps_the_seed: impl FnOnce(&mut World) -> Result<(), Failure>,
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
    keeps_the_seed(world)?;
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

/// A new device in the network of a host, and its announcement.
struct Came {
    host: usize,
    device: usize,
    announcement: Envelope,
    mark: usize,
}

/// The announcement is given to the host again, and the network settles: what the host returned, whether the new
/// device is bootstrapped, and how many devices the group owner admits.
fn comes_again(
    world: &mut World,
    test: &str,
    group: &mut Group,
    came: Came,
) -> Result<(cpb_status, bool, usize), Failure> {
    let Came { host, device, announcement, mark } = came;
    let again = world.inject(Participant::Device(host), &announcement.from_address, announcement.bytes)?.status;
    settle_network(world, test)?;
    let is_bootstrapped = reported_kind(world, device, mark, BOOTSTRAPPED);
    let admitted = if is_bootstrapped { admit_held_devices(world, test, group)?.len() } else { 0 };
    Ok((again, is_bootstrapped, admitted))
}

/// The write that the session of a host waits for failed, at a startup or later, and a new device comes. The
/// session stays unannounced until `cpb_core_start_session` (api.md 5.2), and a host without a session has nothing to
/// answer with: it discards the announcement, asks for nothing and keeps the code open. Once the session is
/// started again and the record is written, the announcement given again brings the device into the group. A code
/// that the host itself issued is gone with its power, so it is tried in a later session alone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_without_a_session_discards_new_devices_until_it_starts_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/waiting_for_a_seed.rs::\
         a_host_without_a_session_discards_new_devices_until_it_starts_one";
    const RUNS: [(Code, FailedAt); 5] = [
        (Code::OfTheHost, FailedAt::ALaterSession),
        (Code::OfTheNewDevice, FailedAt::ALaterSession),
        (Code::OfTheNewDevice, FailedAt::AStartup),
        (Code::Short, FailedAt::ALaterSession),
        (Code::Short, FailedAt::AStartup),
    ];
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let while_it_waits = required(
        TEST,
        &[],
        "api.md 4.1, 5.2, 7.2, 7.3, A.5; format C.3",
        "a host whose write of CPB_RECORD_BOOT_COUNT_AND_SEED for a session failed discards the first announcement of \
         a new device: CPB_STATUS_DISCARDED, the log names CPB_CHECK_NONE, no message, no store request, no event and \
         the same state snapshot",
    );
    let after_the_start = required(
        TEST,
        &[],
        "api.md 5.2, 7.2, 7.3; format 8.2, 8.6, C.3",
        "once cpb_core_start_session has brought the write again and it is confirmed, the same announcement is taken, \
         and the new device is bootstrapped with the code, which stayed open, and admitted",
    );
    let mut failed = Vec::new();
    for suite in suites {
        for (kind, failed_at) in RUNS.into_iter().filter(|(kind, _)| goes_with(suite, *kind)) {
            let mut world = World::new(SEED);
            let mut group = hosted_group(&mut world, TEST, suite)?;
            let host = group.host.device;
            let device = new_device(&mut world, TEST, "new device", suite)?;
            let announcement = announcement_after(&mut world, TEST, (host, device), kind, |world| {
                seed_not_written(world, TEST, host, failed_at)
            })?;
            let run = format!("{suite:?}, {kind:?}, the write failed at {failed_at:?}");
            let mark = world.mark();
            let message = (announcement.from_address.as_slice(), announcement.bytes.clone());
            let check = cpb_check::CPB_CHECK_NONE;
            if let Some(done) = done_in_place_of_a_discard(&mut world, while_it_waits, host, message, check)? {
                failed.push(format!("{run}: in place of the discard {done}"));
            }
            settle_network(&mut world, TEST)?;
            let started_at = world.mark();
            let started = world.start_session(host)?.status;
            settle_network(&mut world, TEST)?;
            let writes = world.writes_since(Participant::Device(host), started_at);
            let came = Came { host, device, announcement, mark };
            let (again, is_bootstrapped, admitted) = comes_again(&mut world, TEST, &mut group, came)?;
            let observed = format!(
                "{run}: the session {started:?}, written {writes:?}; the announcement given again {again:?}; \
                 bootstrapped {is_bootstrapped}, {admitted} admitted"
            );
            let held = [started, again] == [cpb_status::CPB_STATUS_OK; 2]
                && writes == [true]
                && is_bootstrapped
                && admitted == 1;
            if record(&world, after_the_start, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The same write of a startup only waits for its confirmation: the core has no random values yet, and
/// `cpb_core_receive` of the announcement returns `CPB_STATUS_SEED_NOT_STORED`. Once the write is confirmed, the
/// announcement given again brings the device into the group.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_comes_again_once_the_seed_is_confirmed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/waiting_for_a_seed.rs::a_new_device_comes_again_once_the_seed_is_confirmed";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let claim = required(
        TEST,
        &[],
        "api.md 2.5, 7.2, 7.3; format C.3",
        "cpb_core_receive of the first announcement of a new device on a host whose write of \
         CPB_RECORD_BOOT_COUNT_AND_SEED at its startup is not confirmed returns CPB_STATUS_SEED_NOT_STORED; given \
         again after the confirmation it is taken, and the new device is bootstrapped and admitted",
    );
    let mut failed = Vec::new();
    for suite in suites {
        for kind in [Code::OfTheNewDevice, Code::Short].into_iter().filter(|kind| goes_with(suite, *kind)) {
            let mut world = World::new(SEED);
            let mut group = hosted_group(&mut world, TEST, suite)?;
            let host = group.host.device;
            let device = new_device(&mut world, TEST, "new device", suite)?;
            let announcement = announcement_after(&mut world, TEST, (host, device), kind, |world| {
                world.left_unconfirmed.push((host, SEED_RECORD));
                world.lose_power(host)?;
                let call = world.start_device(host, Start::default())?;
                step_ok(world, TEST, "api.md 3.1", call)
            })?;
            let mark = world.mark();
            let participant = Participant::Device(host);
            let first = world.inject(participant, &announcement.from_address, announcement.bytes.clone())?.status;
            world.left_unconfirmed.clear();
            world.answer_held_stores(host)?;
            settle_network(&mut world, TEST)?;
            let came = Came { host, device, announcement, mark };
            let (again, is_bootstrapped, admitted) = comes_again(&mut world, TEST, &mut group, came)?;
            let observed = format!(
                "{suite:?}, {kind:?}: the announcement {first:?}, given again after the confirmation {again:?}; \
                 bootstrapped {is_bootstrapped}, {admitted} admitted"
            );
            let held = first == cpb_status::CPB_STATUS_SEED_NOT_STORED
                && again == cpb_status::CPB_STATUS_OK
                && is_bootstrapped
                && admitted == 1;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a device says of its readiness, and of a transfer that its application asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Readiness {
    /// `cpb_core_state.ready`.
    ready: bool,
    /// How often it reported `CPB_EVENT_READY`.
    told: usize,
    /// What `cpb_core_open_transfer` and `cpb_core_send_data` return.
    given: [cpb_status; 2],
    /// How many messages it sent.
    sent: usize,
}

/// A device that has no session.
const WITHOUT_A_SESSION: Readiness =
    Readiness { ready: false, told: 0, given: [cpb_status::CPB_STATUS_NOT_READY; 2], sent: 0 };

/// What `sender` has said of its readiness since `mark`, and says of a transfer to `receiver`.
fn readiness(world: &mut World, sender: &Member, receiver: &Member, mark: usize) -> Result<Readiness, Failure> {
    let participant = Participant::Device(sender.device);
    let ready = state_of(world, sender.device)?.ready;
    let (opened, transfer) = open_run_transfer(world, sender, receiver, RUN_TRANSFER_LENGTH)?;
    let given = send_run_packet(world, sender, receiver, transfer, FIRST_DATA_PACKET, false)?;
    let told = world.events_since(participant, mark).iter().filter(|event| event.kind == READY).count();
    Ok(Readiness { ready, told, given: [opened, given], sent: world.sent_since(participant, mark).len() })
}

/// The write that a session waits for is not confirmed yet, and then fails, on the host or on a group member, at a
/// startup or later. Without a session neither is ready, though the host issued the certificate of its group state
/// itself, nor is it told so, and a transfer is refused for the state of the device (api.md 4.3). Once the session
/// is started again and the record is written, the device is told that the session started and then, once, that it
/// is ready.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_without_a_session_is_not_ready() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/waiting_for_a_seed.rs::a_device_without_a_session_is_not_ready";
    let suite = run_suite(TEST)?;
    let mut failed = Vec::new();
    for (place, failed_at) in [
        (None, FailedAt::AStartup),
        (None, FailedAt::ALaterSession),
        (Some(0), FailedAt::AStartup),
        (Some(0), FailedAt::ALaterSession),
    ] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, RECEIVER + 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (sender, receiver) = match place {
            Some(place) => (member_at(&group, place)?, member_at(&group, RECEIVER)?),
            None => (group.host.clone(), member_at(&group, RECEIVER)?),
        };
        let participant = Participant::Device(sender.device);
        if failed_at == FailedAt::AStartup {
            world.lose_power(sender.device)?;
            let call = world.prepare_device(sender.device, Start::default())?;
            step_ok(&world, TEST, "api.md 3.1", call)?;
        }
        world.stores_held.push(sender.device);
        let mark = world.mark();
        let call = world.start_session(sender.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let waiting = readiness(&mut world, &sender, &receiver, mark)?;
        world.stores_held.clear();
        world.fails_at_write.push((sender.device, SEED_RECORD));
        world.answer_held_stores(sender.device)?;
        world.fails_at_write.clear();
        let writes = world.writes_since(participant, mark);
        let failed_write = readiness(&mut world, &sender, &receiver, mark)?;

        let mark = world.mark();
        let call = world.start_session(sender.device)?;
        step_ok(&world, TEST, "api.md 3.1, 5.2", call)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, sender.device)?.ready;
        let events = world.events_since(participant, mark);
        let told: Vec<cpb_event_kind> =
            events.iter().map(|event| event.kind).filter(|kind| [STARTED, READY].contains(kind)).collect();
        let is_right =
            [waiting, failed_write] == [WITHOUT_A_SESSION; 2] && writes == [false] && after && told == [STARTED, READY];
        let observed = format!(
            "{}, {failed_at:?}: while the write waits {waiting:?}; writes {writes:?}, after it {failed_write:?}; in \
             the next session ready {after}, events {told:?}",
            if place.is_some() { "a group member" } else { "the host" }
        );
        let claim = required(
            TEST,
            &[],
            "api.md 4.3, 5.2, A.2; format 9.5",
            "a device whose session waits for a record that is not written, or whose write failed, is not ready and \
             not told so, gives CPB_STATUS_NOT_READY for a transfer and sends nothing; in the next session it is told \
             that the session started and then, once, that it is ready",
        );
        record(&world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
