// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a core does once it refused a record (api.md 5.2, A.1): it goes no further, so every function that takes
//! the core returns `CPB_STATUS_WRONG_STATE`, but those that say what happened and the one that ends the core. And
//! when it refuses one: a record comes too late once the device has its key (api.md 3.1), and the registration of a
//! short bootstrapping code that nobody could use is refused at the start, before a person opens a window with it
//! (api.md 5.2, 7.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_digits, short_code_suites, skip_without_short_code,
};
use cpb_conformance::core_commands::{Arguments, Command, PROPOSED_NAME, arguments, donor, invoke};
use cpb_conformance::group::{new_device, step, step_ok};
use cpb_conformance::observe::{required, supported_suites};
use cpb_conformance::states::{DeviceState, Subject, reach};
use cpb_conformance::{Failure, SUITES, build_features, fail_if_any, life_cycle_suite, record, skip, supports};
use cpb_simulator::device::struct_size;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Record, RecordName, RecordStore};
use cpb_simulator::{DeviceConfig, Participant, RecordOrder, Start, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, CPB_MIN_PBKDF_ITERATIONS, cpb_build_feature, cpb_cipher_suite, cpb_core, cpb_core_state,
    cpb_diagnostics_mode, cpb_event, cpb_group_state_source, cpb_key_location, cpb_record_kind, cpb_signature_request,
    cpb_status, cpb_store, cpb_transmit,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_4655_5345_4400;

const WRONG_STATE: cpb_status = cpb_status::CPB_STATUS_WRONG_STATE;
const REGISTRATION: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION;
const DEVICE_KEY: cpb_record_kind = cpb_record_kind::CPB_RECORD_DEVICE_KEY;

/// The interface, from which the test reads which functions take a core.
const HEADER: &str = include_str!("../../../include/cpb.h");
/// What the name of each function of a core begins with, and what follows the name in its declaration.
const CORE_FUNCTION: &str = "cpb_core_";
const PARAMETERS: char = '(';
/// The return type before the name of a function in its declaration.
const RETURNS: &str = "cpb_status ";

/// The functions that make a core: they take none.
const MAKE_A_CORE: [&str; 2] = ["cpb_core_memory_size", "cpb_core_init"];
/// The functions that work after a refused record (api.md A.1, `cpb_core_load_record`).
const STILL_WORK: [&str; 4] = ["cpb_core_get_state", "cpb_core_poll_log", "cpb_core_last_error", "cpb_core_wipe"];

/// An address of a transport, and a message that says nothing.
const ANY_ADDRESS: &[u8] = b"address";
const ANY_MESSAGE: &[u8] = b"message";
/// The number of a store request that no core made, and its confirmation.
const ANY_STORE_ID: u32 = 1;
const WRITTEN: bool = true;
const NO_PLATFORM_CODE: i32 = 0;
/// The first device, line or address, and the start of a record.
const FIRST_POSITION: u32 = 0;
const FIRST_LINE: u16 = 0;
const START_OF_RECORD: u64 = 0;
const KEY_CAPACITY: usize = 4096;

/// The functions that a declaration in the header names and that take a core.
fn functions_of_a_core() -> BTreeSet<&'static str> {
    HEADER
        .lines()
        .filter_map(|line| line.strip_prefix(RETURNS))
        .filter_map(|line| line.split_once(PARAMETERS))
        .map(|(name, _)| name)
        .filter(|name| name.starts_with(CORE_FUNCTION) && !MAKE_A_CORE.contains(name))
        .collect()
}

/// A function that a poll or a reading of the core is made with.
type Polled = (&'static str, fn(*mut cpb_core) -> cpb_status);

/// The functions that give the application what the core has for it, each with an output of its own.
const POLLS: [Polled; 5] = [
    ("cpb_core_poll_deadline", |core| {
        let mut deadline = 0;
        // SAFETY: the core is live and the output is valid for writing.
        unsafe { cpb_sys::cpb_core_poll_deadline(core, &raw mut deadline) }
    }),
    ("cpb_core_poll_transmit", |core| {
        let mut transmit = cpb_transmit { struct_size: struct_size::<cpb_transmit>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        unsafe { cpb_sys::cpb_core_poll_transmit(core, &raw mut transmit) }
    }),
    ("cpb_core_poll_store", |core| {
        let mut store = cpb_store { struct_size: struct_size::<cpb_store>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        unsafe { cpb_sys::cpb_core_poll_store(core, &raw mut store) }
    }),
    ("cpb_core_poll_event", |core| {
        let mut event = cpb_event { struct_size: struct_size::<cpb_event>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        unsafe { cpb_sys::cpb_core_poll_event(core, &raw mut event) }
    }),
    ("cpb_core_poll_signature_request", |core| {
        let mut request =
            cpb_signature_request { struct_size: struct_size::<cpb_signature_request>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        unsafe { cpb_sys::cpb_core_poll_signature_request(core, &raw mut request) }
    }),
];

/// Calls every function that takes a core, but those that still work, on the core of `device`, which nothing polls
/// beside; the name and the status of each call. `key` is a record of the device.
fn call_all(
    world: &mut World,
    device: usize,
    given: &Arguments,
    (name, key): (RecordName, &Record),
) -> Result<Vec<(&'static str, cpb_status)>, Failure> {
    let has_short_code = short_code_digits(given.suite) > 0;
    let mut calls = Vec::new();
    for command in Command::ALL.into_iter().chain(Command::BESIDE_THE_TABLE) {
        if has_short_code || !command.needs_short_code() {
            // A command may be made of several calls, as one with a long argument: the last one counts.
            calls.push((command.function(), invoke(world, device, command, given)?.status));
        }
    }
    let entropy = world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
    let now = world.now;
    let length = u64::try_from(key.bytes.len()).unwrap_or(u64::MAX);
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let of_the_device = [
        holder.set_diagnostics_mode(cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE)?,
        holder.add_entropy(&entropy)?,
        holder.load_record_part(name, length, START_OF_RECORD, &key.bytes)?,
        holder.device_key_into(KEY_CAPACITY)?.0,
        holder.receive(now, ANY_ADDRESS, ANY_MESSAGE, ANY_MESSAGE.len())?,
        holder.handle_timeout(now)?,
        holder.confirm_store(ANY_STORE_ID, WRITTEN, NO_PLATFORM_CODE)?,
        holder.peer(FIRST_POSITION)?.0,
        holder.peer_address(&given.peer, FIRST_POSITION)?.0,
    ];
    calls.extend(of_the_device.map(|call| (call.function, call.status)));
    let source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED;
    let of_the_host = [
        world.admission_request(device, FIRST_POSITION)?.0,
        world.shown_group_state(device, source)?.0,
        world.shown_line(device, source, FIRST_LINE)?.0,
        world.shown_permissions(device, source, (FIRST_LINE, FIRST_LINE))?.0,
        world.draft_find_member(device, &given.peer)?.0,
    ];
    calls.extend(of_the_host.map(|call| (call.function, call.status)));
    for (function, poll) in POLLS {
        calls.push((function, world.core_command(device, function, poll)?.status));
    }
    Ok(calls)
}

/// How the application gives a core a record that it refuses.
#[derive(Clone, Copy, Debug)]
enum Spoiled {
    /// Its first record is of a kind that a later library names.
    LaterKind,
    /// It is the first record, and its bytes are those of another kind.
    FirstRecord,
    /// The same with the last of the records, once all others are taken.
    LastRecord,
}

const SPOILED: [Spoiled; 3] = [Spoiled::LaterKind, Spoiled::FirstRecord, Spoiled::LastRecord];

/// A record kind above every one that this library names.
const LATER_KIND: u32 = 1000;

/// Gives a device without power its records back, spoiled as `spoiled` says; the status of the refusal.
fn refused_at_the_start(
    world: &mut World,
    device: usize,
    records: &RecordStore,
    spoiled: Spoiled,
) -> Result<cpb_status, Failure> {
    let names = records.names();
    let place = match spoiled {
        Spoiled::LaterKind | Spoiled::FirstRecord => 0,
        Spoiled::LastRecord => names.len().saturating_sub(1),
    };
    let name = *names.get(place).ok_or("the device holds no record")?;
    let other = names.iter().find(|other| other.kind != name.kind).ok_or("the device holds one record")?;
    let bytes = records.get(*other).ok_or("no such record")?.bytes.clone();
    let _ = world.prepare_device(device, Start { first_records: 0, ..Start::default() })?;
    if place > 0 {
        let _ = world.give_back(device, names.get(..place).unwrap_or_default())?;
    }
    let given = match spoiled {
        Spoiled::LaterKind => RecordName { kind: LATER_KIND, ..name },
        Spoiled::FirstRecord | Spoiled::LastRecord => name,
    };
    world.unpolled.push(Participant::Device(device));
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    Ok(holder.load_record_part(given, length, START_OF_RECORD, &bytes)?.status)
}

/// Whether the build of the library lacks a part of the interface, whose functions then say so.
fn lacks_a_part() -> bool {
    let all = cpb_build_feature::CPB_BUILD_FEATURE_HOST.0 | cpb_build_feature::CPB_BUILD_FEATURE_KEY_IN_LIBRARY.0;
    build_features() & all != all
}

/// Once the core refused a record, whether the first one or the last, every function that takes it returns
/// `CPB_STATUS_WRONG_STATE` but the four that api.md A.1 names: the ones that change the device, those that read
/// it and those that poll it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn after_a_refused_record_every_function_but_four_gives_wrong_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/refused_records.rs::after_a_refused_record_every_function_but_four_gives_wrong_state";
    let mut failed = Vec::new();
    for state in [DeviceState::Host, DeviceState::Member, DeviceState::NewDevice] {
        for spoiled in SPOILED {
            let mut world = World::new(SEED);
            let subject = reach(&mut world, TEST, state, life_cycle_suite())?;
            let codes = donor(&mut world, TEST, life_cycle_suite())?;
            let given = arguments(&mut world, &subject, &codes)?;
            let Subject { device, .. } = subject;
            world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
            let records = world.devices.get(device).ok_or("no such device")?.store.clone();
            let key = records.names().into_iter().find(|name| name.kind == DEVICE_KEY.0).ok_or("no device key")?;
            let refusal = refused_at_the_start(&mut world, device, &records, spoiled)?;
            let bytes = records.get(key).ok_or("no such record")?;
            let calls = call_all(&mut world, device, &given, (key, bytes))?;
            let holder = world.devices.get_mut(device).ok_or("no such device")?;
            let size = struct_size::<cpb_core_state>();
            let (shown, told) = (holder.get_state_sized(size)?.status, holder.last_error()?.0.status);
            let logged = holder.poll_logs().is_ok();
            let (wiped, _) = world.wipe_device(device)?;
            let is_answered = |status: cpb_status| {
                status == WRONG_STATE || (status == cpb_status::CPB_STATUS_NOT_BUILT && lacks_a_part())
            };
            let others: Vec<_> = calls.iter().filter(|(_, status)| !is_answered(*status)).collect();
            let called: BTreeSet<&str> = calls.iter().map(|(name, _)| *name).chain(STILL_WORK).collect();
            let left_out: Vec<&str> = functions_of_a_core().difference(&called).copied().collect();
            let is_refused =
                [cpb_status::CPB_STATUS_INVALID_RECORD, cpb_status::CPB_STATUS_RECORD_TOO_NEW].contains(&refusal);
            let still_work =
                shown == cpb_status::CPB_STATUS_OK && told == cpb_status::CPB_STATUS_OK && logged && wiped.is_ok();
            let claim = required(
                TEST,
                &[],
                "api.md 5.2, A.1, A.4",
                "after a record that the core refused with CPB_STATUS_RECORD_TOO_NEW or CPB_STATUS_INVALID_RECORD every \
                 function that takes the core returns CPB_STATUS_WRONG_STATE, except cpb_core_get_state, \
                 cpb_core_poll_log, cpb_core_last_error and cpb_core_wipe, which return CPB_STATUS_OK",
            );
            let observed = format!(
                "{}, {spoiled:?}: refused with {refusal:?}; {} calls, of which not CPB_STATUS_WRONG_STATE: \
                 {others:?}; not called: {left_out:?}; state {shown:?}, last error {told:?}, log polled {logged}, \
                 wipe {:?}",
                state.name(),
                calls.len(),
                wiped.status
            );
            let is_whole = left_out.is_empty() || short_code_digits(given.suite) == 0;
            let held = is_refused && others.is_empty() && is_whole && still_work;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// When, after the call that gives a new device its key, a record is given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GivenAfterTheKey {
    /// Before the application answered what that call asked to store.
    AtOnce,
    /// Once it did.
    OnceStored,
}

/// A new device without a record gets its key, made in the core or held outside. The time to give records back is
/// over with that: each record of another new device, its random seed, its key and the registration of its short
/// code, is refused with `CPB_STATUS_WRONG_STATE` and changes nothing, and the device starts.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_record_given_after_the_device_key_was_made_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/refused_records.rs::a_record_given_after_the_device_key_was_made_is_refused";
    const KEYS: [cpb_key_location; 2] = [cpb_key_location::CPB_KEY_IN_LIBRARY, cpb_key_location::CPB_KEY_EXTERNAL];
    let suite = short_code_suites().first().copied().unwrap_or_else(life_cycle_suite);
    let mut world = World::new(SEED);
    let other = new_device(&mut world, TEST, "another device", suite)?;
    if short_code_digits(suite) > 0 {
        let (call, _) = world.issue_short_code(other, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&world, TEST, "api.md 7.3", call)?;
    }
    let public_key = world.device_key(other)?;
    let records = world.devices.get(other).ok_or("no such device")?.store.clone();
    let mut failed = Vec::new();
    for (location, when) in
        KEYS.iter().flat_map(|key| [GivenAfterTheKey::AtOnce, GivenAfterTheKey::OnceStored].map(|when| (*key, when)))
    {
        for (name, given) in records.records() {
            let config = DeviceConfig { device_key_location: location, ..DeviceConfig::new(suite) };
            let device = world.add_device("new device", config);
            let prepared = world.prepare_device(device, Start::default())?;
            step_ok(&world, TEST, "api.md 3.1", prepared)?;
            let made = if location == cpb_key_location::CPB_KEY_IN_LIBRARY {
                world.make_device_key(device, suite)?
            } else {
                world.set_external_device_key(device, suite, &public_key)?
            };
            step_ok(&world, TEST, "api.md 3.1, 5.4", made)?;
            if when == GivenAfterTheKey::OnceStored {
                world.answer_held_stores(device)?;
            }
            let kept = world.devices.get(device).ok_or("no such device")?.store.len();
            let length = u64::try_from(given.bytes.len()).unwrap_or(u64::MAX);
            let holder = world.devices.get_mut(device).ok_or("no such device")?;
            let loaded = holder.load_record_part(*name, length, START_OF_RECORD, &given.bytes)?.status;
            let mark = world.mark();
            world.settle(Participant::Device(device))?;
            let asked = world.stores_asked_since(Participant::Device(device), mark).len();
            let started = world.start_session(device)?.status;
            let claim = required(
                TEST,
                &[],
                "api.md 3.1, 5.2, A.1",
                "once cpb_core_generate_device_key or cpb_core_set_external_device_key gave a new device its key, \
                 cpb_core_load_record returns CPB_STATUS_WRONG_STATE for any record, the device asks to store nothing \
                 for it, and cpb_core_start_session returns CPB_STATUS_OK",
            );
            let kind = cpb_record_kind(name.kind);
            let observed = format!(
                "{location:?}, {when:?}, {kind:?} after the key: {loaded:?}, asked for {asked} records; {kept} \
                 records held; start {started:?}"
            );
            let held = loaded == WRONG_STATE && asked == 0 && started == cpb_status::CPB_STATUS_OK;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Where a new device gets the registration of its short code from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Registered {
    /// It issued the code, so its records are those of its key, its random seed and the registration.
    ByTheDevice,
    /// Its maker wrote the registration before it had a key.
    ByItsMaker,
}

const REGISTERED: [Registered; 2] = [Registered::ByTheDevice, Registered::ByItsMaker];

/// How a new device started from a registration, and what a window with it gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Began {
    /// `function` refused it.
    Refused { function: &'static str, status: cpb_status },
    /// The start took it.
    Started { window: cpb_status },
}

/// Starts a new device of `config` that holds the records of `made`, but the registration `registration`, and opens
/// a window. A device whose maker registered the code makes its key first.
fn begin_with(
    world: &mut World,
    config: &DeviceConfig,
    made: &RecordStore,
    registration: &Record,
    registered: Registered,
) -> Result<Began, Failure> {
    let device = world.add_device("new device", config.clone());
    let mut records = RecordStore::new();
    for (name, held) in made.records() {
        if name.kind == REGISTRATION.0 {
            records.put(*name, registration.clone());
        } else if registered == Registered::ByTheDevice || name.kind != DEVICE_KEY.0 {
            records.put(*name, held.clone());
        }
    }
    if registered == Registered::ByItsMaker {
        // The count of failed attempts is no record of a device without a key.
        let of_the_maker = |name: &RecordName| {
            [REGISTRATION.0, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0].contains(&name.kind)
        };
        let mut kept = RecordStore::new();
        for (name, held) in records.records().filter(|(name, _)| of_the_maker(name)) {
            kept.put(*name, held.clone());
        }
        records = kept;
    }
    world.restore_records(device, &records)?;
    let mut calls =
        vec![world.prepare_device(device, Start { record_order: RecordOrder::ByName, ..Start::default() })?];
    if registered == Registered::ByItsMaker && calls.iter().all(|call| call.is_ok()) {
        let suite = *config.cipher_suites.first().ok_or("the device supports no cipher suite")?;
        calls.push(world.make_device_key(device, suite)?);
    }
    if calls.iter().all(|call| call.is_ok()) {
        calls.push(world.start_session(device)?);
    }
    if let Some(refused) = calls.into_iter().find(|call| !call.is_ok()) {
        return Ok(Began::Refused { function: refused.function, status: refused.status });
    }
    let window = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?.status;
    let _ = world.take_in_flight();
    Ok(Began::Started { window })
}

/// The records of a new device of `suite` that issued a short code, and the registration among them.
fn device_with_a_code(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(RecordStore, Record), Failure> {
    let device = new_device(world, test, "device with a code", suite)?;
    let (call, _) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let records = world.devices.get(device).ok_or("no such device")?.store.clone();
    let registration = records.records().find(|(name, _)| name.kind == REGISTRATION.0).map(|(_, held)| held.clone());
    Ok((records, registration.ok_or("the device holds no registration of its code")?))
}

/// The registration of a short code ends with a point of the curve, and the point with its second coordinate of at
/// least this many bytes: one changed byte of that takes the point off the curve (format 8.6).
const END_OF_THE_POINT: usize = 32;

/// One byte of the registration of a short code changes in storage. Where the core can tell, and it can for the
/// second coordinate of the point, whose curve it knows, it refuses the record while the records are given back or
/// at the start; it never takes a registration with which it then opens no window.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_damaged_registration_is_refused_at_the_start_and_not_at_the_window() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/refused_records.rs::a_damaged_registration_is_refused_at_the_start_and_not_at_the_window";
    /// The bit that changes in a byte.
    const CHANGED_BIT: u8 = 1;
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for (suite, registered) in suites.iter().flat_map(|suite| REGISTERED.map(|registered| (*suite, registered))) {
        let mut world = World::new(SEED);
        let config = DeviceConfig::new(suite);
        let (records, whole) = device_with_a_code(&mut world, TEST, suite)?;
        let unchanged = begin_with(&mut world, &config, &records, &whole, registered)?;
        step(
            &world,
            TEST,
            "api.md 3.1, 7.3",
            "a new device given back the registration of its short code starts and opens a window",
            &format!("{suite:?}, {registered:?}: {unchanged:?}"),
            unchanged == Began::Started { window: cpb_status::CPB_STATUS_OK },
        )?;
        let of_the_point = whole.bytes.len().saturating_sub(END_OF_THE_POINT);
        for place in 0..whole.bytes.len() {
            let mut damaged = whole.clone();
            if let Some(byte) = damaged.bytes.get_mut(place) {
                *byte ^= CHANGED_BIT;
            }
            let began = begin_with(&mut world, &config, &records, &damaged, registered)?;
            let has_to_be_refused = place >= of_the_point;
            let held = match began {
                Began::Refused { status, .. } => !has_to_be_refused || status == cpb_status::CPB_STATUS_INVALID_RECORD,
                Began::Started { window } => !has_to_be_refused && window == cpb_status::CPB_STATUS_OK,
            };
            let claim = required(
                TEST,
                &[],
                "api.md 3.1, 5.2, 7.3, A.4; format 8.6",
                "a new device whose registration of a short code has a point off the curve is refused with \
                 CPB_STATUS_INVALID_RECORD by cpb_core_load_record, by the call that gives it its key or by \
                 cpb_core_start_session; with any changed byte that these take, cpb_core_open_short_code_window \
                 returns CPB_STATUS_OK",
            );
            let observed = format!(
                "{suite:?}, {registered:?}, byte {place} of {} changed, in the point: {has_to_be_refused}: {began:?}",
                whole.bytes.len()
            );
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The registration of a short code is that of a device of another cipher suite, one that the core supports beside
/// its own or one that it does not. The device cannot be bootstrapped with it, so its start refuses the record.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_registration_of_another_cipher_suite_is_refused_at_the_start() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/refused_records.rs::a_registration_of_another_cipher_suite_is_refused_at_the_start";
    let suites = short_code_suites();
    let others: Vec<cpb_cipher_suite> =
        SUITES.into_iter().filter(|suite| supports(*suite).0 && short_code_digits(*suite) > 0).collect();
    if suites.is_empty() || others.iter().all(|other| suites == [*other]) {
        return skip(
            SEED,
            TEST,
            "format 4.11, 8.6",
            "two cipher suites with a short bootstrapping code",
            "the build of the library does not support two of them",
        );
    }
    let mut failed = Vec::new();
    for suite in supported_suites().into_iter().filter(|suite| suites.contains(suite)) {
        let mut world = World::new(SEED);
        let (records, _) = device_with_a_code(&mut world, TEST, suite)?;
        for other in others.iter().copied().filter(|other| *other != suite) {
            let (_, foreign) = device_with_a_code(&mut world, TEST, other)?;
            for (registered, known) in
                REGISTERED.iter().flat_map(|registered| [true, false].map(|known| (*registered, known)))
            {
                let mut config = DeviceConfig::new(suite);
                if known {
                    config.cipher_suites.push(other);
                }
                let began = begin_with(&mut world, &config, &records, &foreign, registered)?;
                let refusals = [cpb_status::CPB_STATUS_INVALID_RECORD, cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE];
                let held = matches!(began, Began::Refused { status, .. } if refusals.contains(&status));
                let claim = required(
                    TEST,
                    &[],
                    "api.md 3.1, 5.2, 7.3, A.4; format 8.6",
                    "a new device given the registration of a short code of another cipher suite than that of its \
                     device key is refused with CPB_STATUS_INVALID_RECORD, or with \
                     CPB_STATUS_UNSUPPORTED_CIPHER_SUITE where its configuration does not name that suite, by \
                     cpb_core_load_record, by the call that gives it its key or by cpb_core_start_session",
                );
                let observed = format!(
                    "{suite:?}, {registered:?}, the registration of {other:?}, which the configuration names: \
                     {known}: {began:?}"
                );
                if record(&world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
