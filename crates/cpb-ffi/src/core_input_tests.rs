// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Calls on a core with something they read in the memory of that core. Each is refused where the
//! interface takes its arguments, before the core reads the bytes; the same bytes in memory of the
//! application reach the core.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::{CStr, c_void};
use core::ptr::null;

use cpb::status::Status;

use crate::bootstrap_api::cpb_core_start_bootstrapping;
use crate::core_api::*;
use crate::core_overlap_tests::{Roomy, call, core_with_room, reference, reference_bytes};
use crate::core_tests::{START_TIME, last_error, suite_values};
use crate::overlap_tests::{Shared, status_of};
use crate::peer_api::cpb_core_receive;
use crate::session_api::cpb_core_supply_signature;
use crate::short_code_api::cpb_core_open_short_code_window;
use crate::transfer_api::*;

/// How many bytes a call is given where it takes a length.
const GIVEN: usize = 16;
/// The same as the length of a whole message or record.
const WHOLE: u64 = 16;
/// The seconds a code or a window of these tests stays open.
const VALID_SECONDS: u32 = 60;
/// The numbers of a request, a transfer and a packet that no core of these tests has.
const NO_NUMBER: u32 = 7;
/// The longest transfer and the application protocol of a transfer.
const TRANSFER_LENGTH: u32 = 16;
const APPLICATION_PROTOCOL: u16 = 1;
/// How the name of a file of the interface ends in the source location of a refusal; that of no file of the core does.
const INTERFACE_FILE: &str = "_api.rs:";

/// A call on a core that reads what lies at the place given.
type CallAt = fn(*mut CoreHandle, *const c_void) -> u32;

/// A call with something it reads: the function, what it reads, and the call.
pub(super) type Reads = (&'static str, CallAt);

/// What the calls find at the place given: a key reference, a transport address or bytes.
pub(super) fn start() -> Vec<u8> {
    reference_bytes()
}

/// Whether the last failure of the core was found where the interface takes its arguments.
fn refused_by_the_interface(core: *mut CoreHandle) -> bool {
    // SAFETY: the library names a source location by a static text with its NUL.
    let location = unsafe { CStr::from_ptr(last_error(core).source_location) };
    location.to_str().unwrap().contains(INTERFACE_FILE)
}

/// Every call of every build that reads bytes, a key reference or an address, once for each.
pub(super) fn calls_that_read() -> Vec<Reads> {
    vec![
        ("cpb_core_add_entropy", |core, place| call!(cpb_core_add_entropy(core, place.cast(), GIVEN))),
        ("cpb_core_load_record", |core, place| {
            call!(cpb_core_load_record(core, u32::MAX, 0, WHOLE, 0, place.cast(), GIVEN))
        }),
        ("cpb_core_set_external_device_key", |core, place| {
            let [suite] = suite_values();
            call!(cpb_core_set_external_device_key(core, suite, place.cast(), GIVEN))
        }),
        ("cpb_core_start_bootstrapping, the code", |core, place| {
            let name = [b'a'; GIVEN];
            call!(cpb_core_start_bootstrapping(core, START_TIME, place.cast(), GIVEN, name.as_ptr(), GIVEN))
        }),
        ("cpb_core_start_bootstrapping, the name", |core, place| {
            let code = [0; GIVEN];
            call!(cpb_core_start_bootstrapping(core, START_TIME, code.as_ptr(), GIVEN, place.cast(), GIVEN))
        }),
        ("cpb_core_open_short_code_window", |core, place| {
            call!(cpb_core_open_short_code_window(core, START_TIME, VALID_SECONDS, place.cast(), GIVEN))
        }),
        ("cpb_core_receive, the address", |core, place| {
            let bytes = [0; GIVEN];
            call!(cpb_core_receive(core, START_TIME, place.cast(), WHOLE, 0, bytes.as_ptr(), GIVEN))
        }),
        ("cpb_core_receive, the bytes", |core, place| {
            let mut address = TransportAddressFields { length: 1, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
            call!(cpb_core_receive(core, START_TIME, &raw mut address, WHOLE, 0, place.cast(), GIVEN))
        }),
        ("cpb_core_supply_signature", |core, place| {
            call!(cpb_core_supply_signature(core, NO_NUMBER, place.cast(), GIVEN))
        }),
        ("cpb_core_open_transfer", |core, place| {
            let (receiver, mut number) = (place.cast(), 0);
            call!(cpb_core_open_transfer(
                core,
                START_TIME,
                receiver,
                TRANSFER_LENGTH,
                APPLICATION_PROTOCOL,
                &raw mut number,
            ))
        }),
        ("cpb_core_send_data, the receiver", |core, place| {
            let (receiver, payload) = (place.cast(), [0; GIVEN]);
            let bytes = payload.as_ptr();
            call!(cpb_core_send_data(core, START_TIME, receiver, NO_NUMBER, NO_NUMBER, false, bytes, GIVEN))
        }),
        ("cpb_core_send_data, the payload", |core, place| {
            let receiver = reference();
            let (to, bytes) = (&raw const receiver, place.cast());
            call!(cpb_core_send_data(core, START_TIME, to, NO_NUMBER, NO_NUMBER, false, bytes, GIVEN))
        }),
        ("cpb_core_cancel_transfer", |core, place| {
            call!(cpb_core_cancel_transfer(core, START_TIME, place.cast(), NO_NUMBER))
        }),
        ("cpb_core_forget_transfers", |core, place| call!(cpb_core_forget_transfers(core, place.cast(), NO_NUMBER))),
        ("cpb_core_forget_packets", |core, place| {
            call!(cpb_core_forget_packets(core, place.cast(), NO_NUMBER, NO_NUMBER))
        }),
    ]
}

/// The calls of `calls` that the core gets with what they read in its own memory, or that the
/// interface refuses with the same bytes in memory of the application: each with its status.
fn read_from_the_core(calls: Vec<Reads>) -> Vec<(&'static str, &'static str, Status)> {
    let mut wrong = Vec::new();
    for (name, call) in calls {
        let Roomy { handle, .. } = &core_with_room();
        let mut own = Shared::starting_with(&start());
        let status = status_of(call(*handle, own.at::<c_void>(0)));
        if status != Status::Ok && refused_by_the_interface(*handle) {
            wrong.push((name, "in memory of the application", status));
        }
        let core = core_with_room();
        let start = start();
        // SAFETY: the room is longer than what the calls read, and the core leaves it alone.
        unsafe { core.room.cast::<u8>().copy_from_nonoverlapping(start.as_ptr(), start.len()) };
        let before = core.room_bytes();
        let status = status_of(call(core.handle, core.room));
        let refused = status == Status::InvalidArgument && refused_by_the_interface(core.handle);
        if !refused || core.room_bytes() != before {
            wrong.push((name, "in the memory of the core", status));
        }
    }
    wrong
}

#[test]
fn nothing_a_call_reads_lies_in_the_memory_of_its_core() {
    assert_eq!(read_from_the_core(calls_that_read()), []);
}

#[test]
fn no_bytes_lie_nowhere_whatever_the_pointer_beside_their_length() {
    let core = core_with_room();
    for place in [null(), core.room.cast_const()] {
        assert_eq!(status_of(call!(cpb_core_add_entropy(core.handle, place.cast(), 0))), Status::Ok);
    }
}

#[test]
fn a_core_reads_what_lies_in_the_memory_of_another_core() {
    let (first, second) = (core_with_room(), core_with_room());
    assert_eq!(status_of(call!(cpb_core_add_entropy(first.handle, second.room.cast(), GIVEN))), Status::Ok);
}

pub(super) mod of_a_host {
    use super::*;
    use crate::bootstrap_api::{
        cpb_core_accept_bootstrapping_code, cpb_core_issue_bootstrapping_code, cpb_core_set_code_note,
    };
    use crate::host_api::{cpb_core_cancel_suspension, cpb_core_suspend_member};
    use crate::manage_api::*;
    use crate::short_code_api::cpb_core_enter_short_code;

    /// More bytes than a bootstrapping code has.
    const CODE_ROOM: usize = 1_024;

    /// Every call of a host that reads bytes or a key reference and that may leave a log record,
    /// once for each.
    pub(crate) fn calls_that_read() -> Vec<Reads> {
        vec![
            ("cpb_core_issue_bootstrapping_code", |core, place| {
                let (mut code, mut length, mut number) = ([0; CODE_ROOM], 0, 0);
                let (device, to, to_length) = (place.cast(), code.as_mut_ptr(), &raw mut length);
                call!(cpb_core_issue_bootstrapping_code(
                    core,
                    START_TIME,
                    VALID_SECONDS,
                    device,
                    to,
                    CODE_ROOM,
                    to_length,
                    &raw mut number,
                ))
            }),
            ("cpb_core_accept_bootstrapping_code", |core, place| {
                let (code, mut number) = (place.cast(), 0);
                call!(
                    cpb_core_accept_bootstrapping_code(core, START_TIME, VALID_SECONDS, code, GIVEN, &raw mut number,)
                )
            }),
            ("cpb_core_set_code_note", |core, place| call!(cpb_core_set_code_note(core, 1, place.cast(), GIVEN))),
            ("cpb_core_enter_short_code", |core, place| {
                let (digits, mut number) = (place.cast(), 0);
                call!(cpb_core_enter_short_code(core, START_TIME, VALID_SECONDS, digits, GIVEN, &raw mut number))
            }),
            ("cpb_core_suspend_member", |core, place| call!(cpb_core_suspend_member(core, START_TIME, place.cast()))),
            ("cpb_core_cancel_suspension", |core, place| {
                call!(cpb_core_cancel_suspension(core, START_TIME, place.cast()))
            }),
            ("cpb_core_create_group, the confirming key", |core, place| {
                let ([suite], key) = (suite_values(), [0; GIVEN]);
                call!(cpb_core_create_group(core, suite, place.cast(), GIVEN, key.as_ptr(), GIVEN))
            }),
            ("cpb_core_create_group, the recovery key", |core, place| {
                let ([suite], key) = (suite_values(), [0; GIVEN]);
                call!(cpb_core_create_group(core, suite, key.as_ptr(), GIVEN, place.cast(), GIVEN))
            }),
            ("cpb_core_take_group_copy, the copy", |core, place| {
                let key = [0; GIVEN];
                call!(cpb_core_take_group_copy(core, START_TIME, WHOLE, 0, place.cast(), GIVEN, key.as_ptr(), GIVEN))
            }),
            ("cpb_core_take_group_copy, the recovery key", |core, place| {
                let copy = [0; GIVEN];
                call!(cpb_core_take_group_copy(core, START_TIME, WHOLE, 0, copy.as_ptr(), GIVEN, place.cast(), GIVEN))
            }),
            ("cpb_core_drop_admission_request", |core, place| {
                call!(cpb_core_drop_admission_request(core, place.cast(), GIVEN))
            }),
            ("cpb_core_draft_add_member, the code number", |core, place| {
                let (name, mut line) = ([b'a'; GIVEN], 0);
                call!(cpb_core_draft_add_member(core, place.cast(), GIVEN, name.as_ptr(), GIVEN, &raw mut line))
            }),
            ("cpb_core_draft_add_member, the name", |core, place| {
                let mut line = 0;
                call!(cpb_core_draft_add_member(core, null(), 0, place.cast(), GIVEN, &raw mut line))
            }),
            ("cpb_core_draft_remove_member", |core, place| call!(cpb_core_draft_remove_member(core, place.cast()))),
            ("cpb_core_draft_set_group_name", |core, place| {
                call!(cpb_core_draft_set_group_name(core, place.cast(), GIVEN))
            }),
            ("cpb_core_draft_set_application_data_hash", |core, place| {
                call!(cpb_core_draft_set_application_data_hash(core, place.cast(), GIVEN))
            }),
            ("cpb_core_approve_draft", |core, place| {
                call!(cpb_core_approve_draft(core, START_TIME, place.cast(), GIVEN))
            }),
            ("cpb_core_update_owner_key, the recovery key", |core, place| {
                let key = [0; GIVEN];
                call!(cpb_core_update_owner_key(core, START_TIME, place.cast(), GIVEN, key.as_ptr(), GIVEN))
            }),
            ("cpb_core_update_owner_key, the new recovery key", |core, place| {
                let key = [0; GIVEN];
                call!(cpb_core_update_owner_key(core, START_TIME, key.as_ptr(), GIVEN, place.cast(), GIVEN))
            }),
            ("cpb_core_sign_group_closure", |core, place| {
                call!(cpb_core_sign_group_closure(core, place.cast(), GIVEN))
            }),
        ]
    }

    #[cfg(feature = "host")]
    #[test]
    fn nothing_a_call_of_a_host_reads_lies_in_the_memory_of_its_core() {
        assert_eq!(read_from_the_core(calls_that_read()), []);
    }

    /// The call takes the core as `const` and leaves no log record, so its status alone tells.
    #[cfg(feature = "host")]
    #[test]
    fn the_device_a_draft_is_searched_for_lies_outside_the_memory_of_the_core() {
        let core = core_with_room();
        let (own, mut line) = (reference(), 0);
        let find = |core, device, line| call!(cpb_core_draft_find_member(core, device, line));
        let outside = status_of(find(core.handle, &raw const own, &raw mut line));
        // SAFETY: the room is longer than a key reference, and the core leaves it alone.
        unsafe { core.room.cast::<KeyReferenceFields>().write(own) };
        let inside = status_of(find(core.handle, core.room.cast(), &raw mut line));
        assert_eq!((outside, inside), (Status::NotHost, Status::InvalidArgument));
    }
}
