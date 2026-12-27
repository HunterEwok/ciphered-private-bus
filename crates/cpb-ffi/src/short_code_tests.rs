// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the short bootstrapping code called as a C program calls them, on the devices of
//! `bootstrap_tests`: a whole bootstrapping, the events of the code, and every answer to arguments a
//! function refuses.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library"))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::c_char;
use core::ptr::{null, null_mut};

use cpb::codec::MIN_PBKDF_ITERATIONS;
use cpb::device::events::{EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED, EVENT_KIND_SHORT_CODE_WINDOW_CLOSED};
use cpb::device::short_code_device::WindowCloseReason;
use cpb::device::short_code_records::MAX_SHORT_CODE_DIGITS;
use cpb::status::Status;

use crate::core_api::{CoreLimits, EventFields, cpb_core_poll_event};
use crate::device_tests::{Device, GROUP_LIMITS, SUITE, device_outside, status, store_all};
use crate::short_code_api::{
    cpb_core_close_short_code_window, cpb_core_enter_short_code, cpb_core_issue_short_code,
    cpb_core_open_short_code_window,
};

/// The time of the calls.
const TIME: u64 = 1_000;
/// How long a window and a code stay open.
const VALID_SECONDS: u32 = 60;
/// The time at which a window opened at [`TIME`] closes.
const WINDOW_END: u64 = TIME + 60_000;
/// A number no code has.
const NO_CODE: u32 = u32::MAX;
/// A length no call writes.
const UNWRITTEN: usize = usize::MAX;
/// The name the new device proposes.
const NAME: &[u8] = b"kitchen lamp";
/// What a buffer for the digits holds before the call.
const UNTOUCHED: u8 = b'-';
/// One code and one admission request.
const ONE_AT_A_TIME: CoreLimits = CoreLimits { max_admission_requests: 1, max_bootstrapping_codes: 1, ..GROUP_LIMITS };

/// How many digits a code of the suite of the tests has.
fn digit_count() -> usize {
    SUITE.lengths().short_code_digits.unwrap()
}

/// Issues a short code of `device` into a buffer of `capacity` bytes: the answer, the length and the buffer.
fn issue(device: &Device, iterations: u32, capacity: usize) -> (Status, usize, Vec<u8>) {
    let (mut digits, mut length) = (vec![UNTOUCHED; capacity], UNWRITTEN);
    // SAFETY: the core is live and the pointers are to values of the test.
    let given = unsafe {
        cpb_core_issue_short_code(device.core, iterations, digits.as_mut_ptr().cast(), capacity, &raw mut length)
    };
    (status(given), length, digits)
}

/// Opens a window of `device` for `seconds` seconds, proposing `name`.
fn open(device: &Device, seconds: u32, name: &[u8]) -> Status {
    // SAFETY: the core is live and the bytes are the test's.
    status(unsafe { cpb_core_open_short_code_window(device.core, TIME, seconds, name.as_ptr(), name.len()) })
}

/// Closes the window of `device`.
fn close(device: &Device) -> Status {
    // SAFETY: the core is live.
    status(unsafe { cpb_core_close_short_code_window(device.core, TIME) })
}

/// The events of the short code that `device` has waiting; the others are polled too. The kind, the counts
/// and the reason of each.
fn events(device: &Device) -> Vec<(u32, [u32; 2], u32)> {
    let kinds = [EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED, EVENT_KIND_SHORT_CODE_WINDOW_CLOSED];
    let mut seen = Vec::new();
    loop {
        // SAFETY: plain data, filled by the call.
        let mut event: EventFields = unsafe { core::mem::zeroed() };
        event.struct_size = u32::try_from(size_of::<EventFields>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_event(device.core, &raw mut event) });
        if polled == Status::Empty {
            return seen;
        }
        assert_eq!(polled, Status::Ok);
        if kinds.contains(&event.kind) {
            // SAFETY: the kind names the member the core wrote.
            let detail = unsafe { event.detail.short_code };
            seen.push((event.kind, [detail.failures, detail.failures_in_a_row], detail.close_reason));
        }
    }
}

/// The end of a window with no failed attempt, for `reason`.
fn closed(reason: WindowCloseReason) -> Vec<(u32, [u32; 2], u32)> {
    vec![(EVENT_KIND_SHORT_CODE_WINDOW_CLOSED, [0, 0], reason.value())]
}

#[test]
#[cfg_attr(miri, ignore = "PBKDF2 and the registration of a code take more than five minutes under Miri")]
fn a_short_code_is_issued_and_its_window_opened_and_closed() {
    let new = device_outside(ONE_AT_A_TIME);
    assert_eq!(open(&new, VALID_SECONDS, NAME), Status::ShortCodeWindowClosed);
    assert_eq!(close(&new), Status::ShortCodeWindowClosed);
    let small = issue(&new, MIN_PBKDF_ITERATIONS, 0);
    assert_eq!((small.0, small.1), (Status::BufferTooSmall, digit_count()));
    let short = issue(&new, MIN_PBKDF_ITERATIONS, digit_count() - 1);
    assert_eq!((short.0, short.1), (Status::BufferTooSmall, digit_count()));
    assert!(short.2.iter().all(|byte| *byte == UNTOUCHED));
    let none = issue(&new, 0, MAX_SHORT_CODE_DIGITS);
    assert_eq!((none.0, none.1), (Status::InvalidArgument, UNWRITTEN));
    // The digits have no NUL after them.
    let (given, length, digits) = issue(&new, MIN_PBKDF_ITERATIONS, MAX_SHORT_CODE_DIGITS);
    assert_eq!((given, length), (Status::Ok, digit_count()));
    assert!(digits[..length].iter().all(u8::is_ascii_digit));
    assert!(digits[length..].iter().all(|byte| *byte == UNTOUCHED));
    assert_eq!(open(&new, VALID_SECONDS, NAME), Status::WrongState, "its record is not written yet");
    store_all(new.core);

    assert_eq!(open(&new, 0, NAME), Status::InvalidArgument);
    assert_eq!(open(&new, VALID_SECONDS, b""), Status::InvalidArgument);
    assert_eq!(open(&new, VALID_SECONDS, NAME), Status::Ok);
    store_all(new.core);
    assert_eq!(close(&new), Status::Ok);
    assert_eq!(events(&new), closed(WindowCloseReason::ClosedEarly));
    assert_eq!(open(&new, VALID_SECONDS, NAME), Status::Ok);
    store_all(new.core);
    // SAFETY: the core is live.
    let ticked = unsafe { crate::session_api::cpb_core_handle_timeout(new.core, WINDOW_END) };
    assert_eq!(status(ticked), Status::Ok);
    assert_eq!(events(&new), closed(WindowCloseReason::TimePassed));
}

#[test]
fn arguments_that_are_none_are_refused_by_the_functions_of_the_short_code() {
    let new = device_outside(ONE_AT_A_TIME);
    let (mut length, mut digits) = (UNWRITTEN, [0; MAX_SHORT_CODE_DIGITS].map(|byte: u8| byte.cast_signed()));
    let place: *mut c_char = digits.as_mut_ptr().cast();
    // SAFETY: each core is null or live, and each call gives one null pointer, which is not used.
    let answers = unsafe {
        [
            cpb_core_issue_short_code(null_mut(), MIN_PBKDF_ITERATIONS, place, digits.len(), &raw mut length),
            cpb_core_issue_short_code(new.core, MIN_PBKDF_ITERATIONS, null_mut(), digits.len(), &raw mut length),
            cpb_core_issue_short_code(new.core, MIN_PBKDF_ITERATIONS, place, digits.len(), null_mut()),
            cpb_core_open_short_code_window(null_mut(), TIME, VALID_SECONDS, NAME.as_ptr(), NAME.len()),
            cpb_core_open_short_code_window(new.core, TIME, VALID_SECONDS, null(), NAME.len()),
            cpb_core_close_short_code_window(null_mut(), TIME),
        ]
    };
    assert_eq!(answers.map(status), [Status::InvalidArgument; 6]);
    assert_eq!((length, digits), (UNWRITTEN, [0; MAX_SHORT_CODE_DIGITS]));
}

#[test]
fn typing_a_short_code_is_a_function_of_the_host_part() {
    let new = device_outside(ONE_AT_A_TIME);
    let mut code_id = NO_CODE;
    let enter = |core| {
        // SAFETY: the core is null or live, and the number is the test's.
        status(unsafe { cpb_core_enter_short_code(core, TIME, VALID_SECONDS, null(), 0, &raw mut code_id) })
    };
    let expected =
        if cfg!(feature = "host") { [Status::InvalidArgument, Status::WrongState] } else { [Status::NotBuilt; 2] };
    assert_eq!([null_mut(), new.core].map(enter), expected);
    assert_eq!(code_id, NO_CODE);
}

#[cfg(feature = "host")]
mod with_host {
    use cpb::device::bootstrap_codes::CodeCloseReason;
    use cpb::device::events::EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED;
    use cpb::device::names::{RecordKind, Role};

    use super::*;
    use crate::bootstrap_api::cpb_core_revoke_bootstrapping_code;
    use crate::core_api::{CoreHandle, Store, cpb_core_confirm_store, cpb_core_poll_store};
    use crate::device_tests::{settle, state_of};
    use crate::group_tests::{HOST, device_of_group};
    use crate::peer_api::cpb_core_receive;
    use crate::session_api::{Transmit, cpb_core_poll_transmit};

    /// The digits of a code `device` issues, its records written.
    fn issued(device: &Device) -> Vec<u8> {
        let (given, length, digits) = issue(device, MIN_PBKDF_ITERATIONS, digit_count());
        assert_eq!((given, length), (Status::Ok, digits.len()));
        assert!(digits.iter().all(u8::is_ascii_digit));
        store_all(device.core);
        digits
    }

    /// Confirms the records of `core`, those of the failed attempts as not written; how many of these came.
    fn store_without_failures(core: *mut CoreHandle) -> usize {
        let mut refused = 0_usize;
        loop {
            // SAFETY: `Store` is plain data; the size is set as the caller sets it.
            let mut store: Store = unsafe { core::mem::zeroed() };
            store.struct_size = u32::try_from(size_of::<Store>()).unwrap();
            // SAFETY: the core is live and the structure is the test's.
            if status(unsafe { cpb_core_poll_store(core, &raw mut store) }) == Status::Empty {
                return refused;
            }
            let end = store.offset.checked_add(u64::try_from(store.part.length).unwrap()).unwrap();
            if end < store.record_length {
                continue;
            }
            let of_failures = store.record_kind == RecordKind::ShortCodeFailures.value();
            let answer = if of_failures { Status::StorageFailed } else { Status::Ok };
            // SAFETY: the core is live.
            let confirmed = unsafe { cpb_core_confirm_store(core, store.store_id, answer.value(), 0) };
            assert_eq!(status(confirmed), Status::Ok);
            refused = refused.checked_add(usize::from(of_failures)).unwrap();
        }
    }

    /// A host of a group and a device outside it.
    fn pair() -> [Device; 2] {
        [device_of_group(HOST, ONE_AT_A_TIME), device_outside(ONE_AT_A_TIME)]
    }

    /// Types `digits` on `host`: the answer and the number of the code.
    fn enter(host: &Device, seconds: u32, digits: &[u8]) -> (Status, u32) {
        let mut code_id = NO_CODE;
        // SAFETY: the core is live and the pointers are to values of the test.
        let taken = unsafe {
            cpb_core_enter_short_code(host.core, TIME, seconds, digits.as_ptr().cast(), digits.len(), &raw mut code_id)
        };
        (status(taken), code_id)
    }

    /// The codes of `host` that closed since its events were last polled: the number and why.
    fn closed_codes(host: &Device) -> Vec<(u32, u32)> {
        let mut codes = Vec::new();
        loop {
            // SAFETY: plain data, filled by the call.
            let mut event: EventFields = unsafe { core::mem::zeroed() };
            event.struct_size = u32::try_from(size_of::<EventFields>()).unwrap();
            // SAFETY: the core is live and the structure is the test's.
            if status(unsafe { cpb_core_poll_event(host.core, &raw mut event) }) == Status::Empty {
                return codes;
            }
            if event.kind == EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED {
                // SAFETY: the kind names the member the core wrote.
                let detail = unsafe { event.detail.bootstrapping };
                codes.push((detail.code_id, detail.close_reason));
            }
        }
    }

    /// Gives `receiver` the one message `sender` has waiting.
    fn carry(sender: &Device, receiver: &Device) -> Status {
        // SAFETY: plain data, filled by the call.
        let mut transmit: Transmit = unsafe { core::mem::zeroed() };
        transmit.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
        let mut taken = Status::Empty;
        loop {
            // SAFETY: the core is live and the structure is the test's.
            if status(unsafe { cpb_core_poll_transmit(sender.core, &raw mut transmit) }) == Status::Empty {
                return taken;
            }
            // SAFETY: the core is live; the part is lent until the next call of the sender.
            taken = status(unsafe {
                cpb_core_receive(
                    receiver.core,
                    TIME,
                    &raw const sender.address,
                    transmit.message_length,
                    transmit.offset,
                    transmit.part.bytes,
                    transmit.part.length,
                )
            });
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "PBKDF2, SPAKE2+ and P-256 signatures of two cores take too long under Miri; the test of \
                  the arguments calls each function under Miri"
    )]
    fn a_new_device_is_bootstrapped_through_the_interface_with_a_short_code() {
        let devices = pair();
        let [host, new] = &devices;
        let digits = issued(new);
        let (taken, code_id) = enter(host, VALID_SECONDS, &digits);
        assert_eq!(taken, Status::Ok);
        assert_ne!(code_id, NO_CODE);

        // An attempt whose count is not written ends, nothing of it is sent, and the counts stay those
        // that are written.
        assert_eq!(open(new, VALID_SECONDS, NAME), Status::Ok);
        store_all(new.core);
        assert_eq!(carry(new, host), Status::Ok);
        store_all(host.core);
        assert_eq!(carry(host, new), Status::Ok);
        assert_eq!(store_without_failures(new.core), 1);
        assert_eq!(carry(new, host), Status::Empty);
        assert_eq!(events(new), [(EVENT_KIND_SHORT_CODE_ATTEMPT_FAILED, [0, 0], 0)]);
        assert_eq!(close(new), Status::Ok);
        let reason = WindowCloseReason::ClosedEarly.value();
        assert_eq!(events(new), [(EVENT_KIND_SHORT_CODE_WINDOW_CLOSED, [0, 0], reason)]);

        assert_eq!(open(new, VALID_SECONDS, NAME), Status::Ok);
        store_all(new.core);
        settle(&devices, TIME);
        let state = state_of(new.core);
        assert_eq!((state.role, state.epoch), (Role::NewDevice.value(), state_of(host.core).epoch));
        assert_eq!(events(new), closed(WindowCloseReason::Succeeded));
        assert_eq!(closed_codes(host), [(code_id, CodeCloseReason::Used.value())]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "the signatures of a host and its group take more than five minutes under Miri")]
    fn a_host_takes_the_digits_a_person_typed_and_closes_the_code_again() {
        let [host, _] = pair();
        let digits: &[u8] = b"40718293";
        for (seconds, typed) in [(0, digits), (VALID_SECONDS, &digits[1..]), (VALID_SECONDS, b"12345678")] {
            assert_eq!(enter(&host, seconds, typed), (Status::InvalidArgument, NO_CODE));
        }
        let mut numbers = [0_u32; 2];
        // SAFETY: the core is live, and each call gives one null or misaligned pointer, which is not used.
        let answers = unsafe {
            let misaligned = numbers.as_mut_ptr().wrapping_byte_add(1);
            [
                cpb_core_enter_short_code(host.core, TIME, VALID_SECONDS, null(), digits.len(), null_mut()),
                cpb_core_enter_short_code(
                    host.core,
                    TIME,
                    VALID_SECONDS,
                    digits.as_ptr().cast(),
                    digits.len(),
                    misaligned,
                ),
            ]
        };
        assert_eq!(answers.map(status), [Status::InvalidArgument; 2]);
        let (taken, code_id) = enter(&host, VALID_SECONDS, digits);
        assert_eq!(taken, Status::Ok);
        assert_eq!(enter(&host, VALID_SECONDS, b"51829304").0, Status::Capacity);
        // SAFETY: the core is live.
        let revoked = unsafe { cpb_core_revoke_bootstrapping_code(host.core, TIME, code_id) };
        assert_eq!(status(revoked), Status::Ok);
        assert_eq!(closed_codes(&host), [(code_id, CodeCloseReason::Revoked.value())]);
        // The number of the code may be left out.
        // SAFETY: the core is live and the digits are the test's.
        let taken = unsafe {
            cpb_core_enter_short_code(host.core, TIME, VALID_SECONDS, digits.as_ptr().cast(), digits.len(), null_mut())
        };
        assert_eq!(status(taken), Status::Ok);
    }
}
