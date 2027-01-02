// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What every function of the interface answers on a core that goes no further: one that refused a record
//! (`api.md` A.1, `cpb_core_load_record`), and one that was wiped (`api.md` 3.4).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::c_void;

use cpb::device::names::{DiagnosticsMode, RecordKind};
use cpb::status::Status;

use crate::core_api::*;
use crate::core_input_tests::Reads;
use crate::core_overlap_tests::{InRoom, ROOM, call, own_config};
use crate::core_tests::{
    Memory, NO_SUCH_STORE, PolledRecord, START_TIME, add_entropy, load, make_core, set_external_key, store_all,
    suite_values,
};
use crate::overlap_tests::status_of;
use crate::session_api::{cpb_core_cancel_signature_request, cpb_core_handle_timeout, cpb_core_set_session_lifetime};
use crate::short_code_api::cpb_core_close_short_code_window;
use crate::transfer_api::cpb_core_set_receive_limit;
use crate::{core_input_tests, core_overlap_tests};

/// The functions a core that refused a record still serves, and the one that makes a core.
const SERVED: [&str; 5] =
    ["cpb_core_get_state", "cpb_core_poll_log", "cpb_core_last_error", "cpb_core_wipe", "cpb_core_init"];
/// A lifetime of a session, in seconds.
const SECONDS: u32 = 600;
/// A signature request no core of these tests has.
const NO_SUCH_REQUEST: u32 = 7;
/// An application protocol and a receive limit for it.
const APPLICATION_PROTOCOL: u16 = 1;
const RECEIVE_LIMIT: u32 = 16;
/// The bytes of a record that is none.
const NO_RECORD: [u8; 16] = [0xEE; 16];

/// A call with nothing but numbers beside the core.
type Plain = (&'static str, fn(*mut CoreHandle) -> u32);

/// The function of the part with a device key held in the library.
const GENERATE_DEVICE_KEY: &str = "cpb_core_generate_device_key";

/// Every call with nothing but numbers beside the core, but those of a host.
fn plain_calls() -> Vec<Plain> {
    vec![
        ("cpb_core_set_diagnostics_mode", |core| {
            call!(cpb_core_set_diagnostics_mode(core, DiagnosticsMode::Debug.value()))
        }),
        (GENERATE_DEVICE_KEY, |core| {
            let [suite] = suite_values();
            call!(cpb_core_generate_device_key(core, suite))
        }),
        ("cpb_core_start_session", |core| call!(cpb_core_start_session(core, START_TIME))),
        ("cpb_core_set_session_lifetime", |core| call!(cpb_core_set_session_lifetime(core, SECONDS))),
        ("cpb_core_handle_timeout", |core| call!(cpb_core_handle_timeout(core, START_TIME))),
        ("cpb_core_confirm_store", |core| call!(cpb_core_confirm_store(core, NO_SUCH_STORE, Status::Ok.value(), 0))),
        ("cpb_core_cancel_signature_request", |core| call!(cpb_core_cancel_signature_request(core, NO_SUCH_REQUEST))),
        ("cpb_core_set_receive_limit", |core| {
            call!(cpb_core_set_receive_limit(core, APPLICATION_PROTOCOL, RECEIVE_LIMIT))
        }),
        ("cpb_core_close_short_code_window", |core| call!(cpb_core_close_short_code_window(core, START_TIME))),
    ]
}

mod of_a_host {
    use core::ptr::null;

    use super::*;
    use crate::bootstrap_api::{cpb_core_revoke_bootstrapping_code, cpb_core_set_code_note};
    use crate::host_api::cpb_core_certify_group_state;
    use crate::manage_api::*;

    /// A bootstrapping code no core of these tests has.
    const NO_SUCH_CODE: u32 = 7;

    pub(super) fn plain_calls() -> Vec<Plain> {
        vec![
            ("cpb_core_certify_group_state", |core| call!(cpb_core_certify_group_state(core, START_TIME))),
            ("cpb_core_revoke_bootstrapping_code", |core| {
                call!(cpb_core_revoke_bootstrapping_code(core, START_TIME, NO_SUCH_CODE))
            }),
            ("cpb_core_set_code_note", |core| call!(cpb_core_set_code_note(core, NO_SUCH_CODE, null(), 0))),
            ("cpb_core_draft_begin", |core| call!(cpb_core_draft_begin(core))),
            ("cpb_core_draft_set_permissions", |core| call!(cpb_core_draft_set_permissions(core, 0, 0, 1, true))),
            ("cpb_core_draft_set_session_lifetime", |core| call!(cpb_core_draft_set_session_lifetime(core, SECONDS))),
        ]
    }
}

/// The records of a device that knows the key it holds outside.
fn records_of_a_key() -> Vec<PolledRecord> {
    let (_memory, core) = make_core(&own_config(&suite_values()));
    set_external_key(core);
    store_all(core)
}

/// A core that took the records of its device key and refused another record, with its memory.
fn refusing_core() -> (Memory, *mut CoreHandle) {
    let suites = suite_values();
    let (memory, core) = make_core(&own_config(&suites));
    for record in records_of_a_key() {
        assert_eq!(status_of(load(core, record.kind, &record.bytes)), Status::Ok);
    }
    let status = status_of(load(core, RecordKind::GroupState.value(), &NO_RECORD));
    assert!(matches!(status, Status::RecordTooNew | Status::InvalidRecord), "{status:?}");
    (memory, core)
}

/// Every call of the interface on a core.
struct Calls {
    plain: Vec<Plain>,
    reading: Vec<Reads>,
    writing: Vec<InRoom>,
}

impl Calls {
    /// Every call, also of the parts this build left out.
    fn all() -> Self {
        let Self { mut plain, mut reading, mut writing } = Self::of_a_host();
        plain.extend(plain_calls());
        reading.extend(core_input_tests::calls_that_read());
        writing.extend(core_overlap_tests::calls_with_an_output());
        Self { plain, reading, writing }
    }

    /// The calls of the host part.
    fn of_a_host() -> Self {
        Self {
            plain: of_a_host::plain_calls(),
            reading: core_input_tests::of_a_host::calls_that_read(),
            writing: core_overlap_tests::of_a_host::calls_with_an_output(),
        }
    }

    /// The names of the functions called.
    fn functions(&self) -> impl Iterator<Item = &'static str> {
        let plain = self.plain.iter().map(|(name, _)| *name);
        let reading = self.reading.iter().map(|(name, _)| *name);
        plain.chain(reading).chain(self.writing.iter().map(|case| case.name)).map(function_of)
    }
}

/// What each function answers on `core`, given what it takes in memory of the application. One core answers
/// all of them: a core for each call takes Miri most of an hour.
fn answers(calls: Calls, core: *mut CoreHandle) -> Vec<(&'static str, Status)> {
    let mut answers = Vec::new();
    for (name, call) in calls.plain {
        answers.push((name, status_of(call(core))));
    }
    for (name, call) in calls.reading {
        let mut place = Memory::new(ROOM);
        let start = core_input_tests::start();
        // SAFETY: the place is longer than what is written.
        unsafe { place.start().cast::<u8>().copy_from_nonoverlapping(start.as_ptr(), start.len()) };
        answers.push((name, status_of(call(core, place.start().cast_const()))));
    }
    for case in calls.writing {
        let mut place = Memory::new(ROOM);
        if case.stated_size != 0 {
            // SAFETY: the place is aligned and holds a `uint32_t`.
            unsafe { place.start().cast::<u32>().write(u32::try_from(case.stated_size).unwrap()) };
        }
        let output: *mut c_void = place.start();
        answers.push((case.name, status_of((case.call)(core, output))));
    }
    answers
}

/// The name of the function in the name of a case.
fn function_of(name: &'static str) -> &'static str {
    name.split(',').next().unwrap()
}

/// The functions of the parts this build left out.
fn left_out() -> Vec<&'static str> {
    let mut functions = Vec::new();
    if !cfg!(feature = "host") {
        functions.extend(Calls::of_a_host().functions());
    }
    if !cfg!(feature = "key-in-library") {
        functions.push(GENERATE_DEVICE_KEY);
    }
    functions
}

/// The answers other than that of a core that goes no further: `CPB_STATUS_WRONG_STATE`, and
/// `CPB_STATUS_NOT_BUILT` of a function of a part this build left out.
fn answers_of_a_core_that_goes_on<'a>(answers: &'a [(&'static str, Status)]) -> Vec<&'a (&'static str, Status)> {
    let left_out = left_out();
    let expected = |name| if left_out.contains(&function_of(name)) { Status::NotBuilt } else { Status::WrongState };
    answers.iter().filter(|(name, status)| *status != expected(name)).collect()
}

#[test]
fn after_a_refused_record_every_call_but_the_four_named_answers_wrong_state() {
    let (_memory, core) = refusing_core();
    let answers = answers(Calls::all(), core);
    let otherwise = answers_of_a_core_that_goes_on(&answers);
    let unexpected: Vec<_> = otherwise.into_iter().filter(|(name, _)| !SERVED.contains(&function_of(name))).collect();
    assert_eq!(unexpected, Vec::<&(&str, Status)>::new());
    // And the snapshot, the log and the last error are there.
    for name in ["cpb_core_get_state", "cpb_core_poll_log", "cpb_core_last_error"] {
        assert!(answers.iter().any(|(case, status)| (*case, *status) == (name, Status::Ok)), "{name}");
    }
    assert_eq!(status_of(call!(cpb_core_wipe(core))), Status::Ok);
}

#[test]
fn after_a_wipe_every_call_answers_wrong_state() {
    let (_memory, core) = make_core(&own_config(&suite_values()));
    add_entropy(core);
    set_external_key(core);
    assert_eq!(status_of(call!(cpb_core_start_session(core, START_TIME))), Status::Ok);
    store_all(core);
    assert_eq!(status_of(call!(cpb_core_wipe(core))), Status::Ok);
    let mut answers = answers(Calls::all(), core);
    answers.push(("cpb_core_wipe", status_of(call!(cpb_core_wipe(core)))));
    assert_eq!(answers_of_a_core_that_goes_on(&answers), Vec::<&(&str, Status)>::new());
}

/// A function that comes to the interface comes to the tests above too.
#[test]
fn the_calls_of_the_tests_are_those_of_the_header() {
    use std::collections::BTreeSet;

    let of_the_header: BTreeSet<&str> = crate::tests::HEADER
        .split("\ncpb_status ")
        .skip(1)
        .filter_map(|declaration| {
            let (name, arguments) = declaration.split_once('(')?;
            let first = arguments.split([',', ')']).next()?.trim();
            matches!(first, "cpb_core *core" | "const cpb_core *core" | "cpb_core **core").then_some(name)
        })
        .collect();
    let mut called: BTreeSet<&str> = Calls::all().functions().collect();
    called.extend(SERVED);
    assert_eq!(called, of_the_header);
}
