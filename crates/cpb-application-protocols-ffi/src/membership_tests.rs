// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Membership Request through the exported functions alone.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each call of an exported function passes the pointers of the test")]

use core::ffi::{c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};

use cpb_application_protocols::{MAX_MEMBERSHIP_RECORD_LENGTH, MEMBERSHIP_REQUEST};
use cpb_ffi::bootstrap_api::{cpb_core_issue_device_bootstrapping_code, cpb_core_start_bootstrapping};
use cpb_ffi::core_api::{CoreHandle, KeyReferenceFields, MEMORY_ALIGNMENT, cpb_core_get_state};
use cpb_ffi::manage_api::{AdmissionRequestFields, cpb_core_drop_admission_request, cpb_core_get_admission_request};
use cpb_ffi::session_api::cpb_core_handle_timeout;
use cpb_ffi::short_code_api::{cpb_core_issue_short_code, cpb_core_open_short_code_window};

use crate::ProtocolsStatus as S;
use crate::device_tests::*;
use crate::membership_api::*;
use crate::memory::ProtocolsHandle;
use crate::object_tests::{an_object_is_offered_and_read, takes_objects};
use crate::structures::*;
use crate::tests::{defined, enumerated};

/// The third device that the tests start, by its place in the network.
const SPEAKER: usize = 2;
const NO_EXCHANGE: ExchangeIdFields = ExchangeIdFields { boot_count: 0, exchange_number: 0 };
const NO_DEVICE: KeyReferenceFields = KeyReferenceFields { length: 0, bytes: [0; 64] };
const CODE_SECONDS: u32 = 600;
/// The entries of the host: one for the phone, and one that is spare.
const MAX_MEMBERS: u32 = 2;
/// A device that is in no group of the tests.
static SOMEONE: KeyReferenceFields = KeyReferenceFields { length: 32, bytes: [7; 64] };
const NAME: &[u8] = b"Door";
/// Iterations with which the new device derives the registration of its short code; real ones are more.
const ITERATIONS: u32 = 1000;
/// The place for a code of a new device; a code of this cipher suite is shorter.
const CODE_CAPACITY: usize = 512;
/// The number of no code.
const NO_CODE: [u8; 32] = [7; 32];

fn host_config() -> MembershipHostConfigFields {
    MembershipHostConfigFields {
        max_members: MAX_MEMBERS,
        max_admission_requests: CORE_LIMITS.max_admission_requests,
        code_seconds: CODE_SECONDS,
        suspend_leaving_members: true,
        ..empty()
    }
}

/// The two numbers of the name of an exchange.
fn numbers(exchange: ExchangeIdFields) -> (u64, u64) {
    (exchange.boot_count.into(), exchange.exchange_number.into())
}

/// A host in memory of its own.
fn new_host(config: &MembershipHostConfigFields) -> (Memory, *mut MembershipHostHandle) {
    let size = cpb_membership_host_size(MAX_MEMBERS);
    let mut memory = Memory::new(size);
    let mut host = null_mut();
    // SAFETY: the pointers are to values of this function, and the memory outlives the host.
    ok(unsafe { cpb_membership_host_init(&raw mut host, memory.start(), size, config) });
    (memory, host)
}

/// The devices, of which the lamp is the host and the phone may bring new ones.
struct Group {
    network: Network,
    _memory: Memory,
    host: *mut MembershipHostHandle,
    /// The group member that asks the host.
    asker: usize,
    /// The record stored last.
    record: Vec<u8>,
}

/// What a call that sends a request gets: the protocols, the core, the time, the host and a place for
/// the name of the exchange.
type Send<'a> =
    &'a dyn Fn(*mut ProtocolsHandle, *mut CoreHandle, u64, *const KeyReferenceFields, *mut ExchangeIdFields) -> u32;

impl Group {
    fn new() -> Self {
        Self::over(Network::new())
    }

    fn over(mut network: Network) -> Self {
        let (memory, host) = new_host(&host_config());
        for (device, longest_response) in [(LAMP, 0), (PHONE, 1)] {
            let (protocols, core, ..) = network.at(device);
            // SAFETY: the handles are live.
            ok(unsafe { cpb_protocols_define_membership_request(protocols, core, longest_response) });
        }
        let phone = network.devices[PHONE].reference;
        // SAFETY: the host is live.
        ok(unsafe { cpb_membership_host_allow(host, &raw const phone, true, true) });
        network.devices[LAMP].host = host;
        Self { network, _memory: memory, host, asker: PHONE, record: Vec::new() }
    }

    /// The record the host gives, stored as `stored` says; whether there was one.
    fn store_record(&mut self, stored: bool) -> bool {
        let (protocols, core, _, now) = self.network.at(LAMP);
        let (mut member, mut length) = (NO_DEVICE, 0);
        let mut record = [NOT_ZERO; MAX_MEMBERSHIP_RECORD_LENGTH];
        // SAFETY: the handles are live and the pointers are to values of this function.
        unsafe {
            let (place, capacity) = (record.as_mut_ptr(), record.len());
            let status = cpb_membership_host_poll_record(self.host, &raw mut member, place, capacity, &raw mut length);
            if status == S::Empty.value() {
                return false;
            }
            ok(status);
            ok(cpb_membership_host_record_stored(self.host, protocols, core, now, &raw const member, stored));
        }
        assert!(same_device(&member, &self.network.devices[self.asker].reference));
        assert!(record[length..].iter().all(|byte| *byte == NOT_ZERO), "nothing is written past the record");
        self.record = record[..length].to_vec();
        true
    }

    /// Carries every message, and lets the host take what came of them.
    fn run(&mut self) {
        loop {
            self.network.run();
            let (protocols, core, _, now) = self.network.at(LAMP);
            let mut is_done = true;
            while let Some(event) = self.network.devices[LAMP].poll() {
                assert_eq!(
                    (event.kind, event.protocol),
                    (enumerated("CPB_PROTOCOLS_EVENT_REQUEST"), MEMBERSHIP_REQUEST)
                );
                // SAFETY: the kind names the member, and the handles are live.
                ok(unsafe {
                    let request = event.detail.request.request;
                    cpb_membership_host_take_request(self.host, protocols, core, now, request)
                });
                is_done = false;
            }
            while self.store_record(true) {
                is_done = false;
            }
            if is_done {
                return;
            }
        }
    }

    /// The member that asks sends a request, whose name is returned.
    fn send(&self, send: Send<'_>) -> ExchangeIdFields {
        let (protocols, core, host, now) = self.network.at(self.asker);
        let mut exchange = NO_EXCHANGE;
        ok(send(protocols, core, now, &raw const host, &raw mut exchange));
        exchange
    }

    /// The response to `exchange` that this member has.
    fn response(&self, exchange: ExchangeIdFields) -> Vec<u8> {
        let event = self.network.devices[self.asker].event();
        assert_eq!(numbers(event.exchange), numbers(exchange));
        // SAFETY: the kind, which the outcome below comes with, names the member.
        let ended = unsafe { event.detail.exchange_ended };
        assert_eq!(ended.outcome, enumerated("CPB_EXCHANGE_OUTCOME_RESPONSE"));
        bytes_of(ended.response)
    }

    /// The member that asks sends a request, and the host answers it.
    fn ask(&mut self, send: Send<'_>) -> (ExchangeIdFields, Vec<u8>) {
        let exchange = self.send(send);
        self.run();
        (exchange, self.response(exchange))
    }

    /// The host says what became of the code of `exchange`.
    #[track_caller]
    fn code_is(&mut self, code: ExchangeIdFields, expected: &str) {
        // SAFETY: the handles are live and the pointers are to values of the test.
        let (_, body) = self.ask(&|protocols, core, now, host, exchange| unsafe {
            cpb_protocols_request_code_state(protocols, core, now, host, &raw const code, exchange)
        });
        let mut state = 0;
        // SAFETY: as above.
        ok(unsafe { cpb_read_code_state(body.as_ptr(), body.len(), &raw mut state) });
        assert_eq!(state, enumerated(&format!("CPB_CODE_STATE_{expected}")));
    }

    /// The code the host gives the phone.
    fn code_of_the_host(&mut self) -> (ExchangeIdFields, Vec<u8>) {
        // SAFETY: as in `code_is`.
        self.ask(&|protocols, core, now, host, exchange| unsafe {
            cpb_protocols_request_code(protocols, core, now, host, exchange)
        })
    }

    /// Gives `code` to the new device, which then waits for the decision of the group owner.
    fn bootstrap(&mut self, device: usize, code: &[u8]) {
        let (new_core, now) = (self.network.devices[device].core, self.network.now);
        // SAFETY: the core is live and the bytes are the test's.
        core_ok(unsafe {
            cpb_core_start_bootstrapping(new_core, now, code.as_ptr(), code.len(), NAME.as_ptr(), NAME.len())
        });
        self.run();
    }

    /// The number of the code with which `device` waits for the decision of the group owner.
    fn number_of_the_code_of(&self, device: usize) -> Vec<u8> {
        let core = self.network.devices[LAMP].core;
        let mut request: AdmissionRequestFields = empty();
        // SAFETY: the core is live and the structure is the test's.
        core_ok(unsafe { cpb_core_get_admission_request(core, 0, &raw mut request) });
        assert!(same_device(&request.device, &self.network.devices[device].reference));
        bytes_of(request.code_number)
    }

    /// The new device came with the code of `exchange`; the group owner then refuses it.
    fn came_with(&mut self, device: usize, exchange: ExchangeIdFields, means: &str) {
        let number = self.number_of_the_code_of(device);
        let phone = self.network.devices[PHONE].reference;
        let means = enumerated(&format!("CPB_CODE_MEANS_{means}"));
        let of_the_phone = |origin: Option<CodeOriginFields>| {
            let origin = origin.unwrap();
            assert!(same_device(&origin.member, &phone));
            assert_eq!(origin.means, means);
        };
        of_the_phone(origin_of(self.host, &number));
        assert!(origin_of(self.host, &NO_CODE).is_none());
        // After a restart the record says it.
        let (_memory, restarted) = new_host(&host_config());
        // SAFETY: the host is live and the pointers are to values of the test.
        ok(unsafe {
            cpb_membership_host_load_record(restarted, &raw const phone, self.record.as_ptr(), self.record.len())
        });
        of_the_phone(origin_of(restarted, &number));
        self.code_is(exchange, "AWAITING_DECISION");
        // SAFETY: the core is live and the bytes are the test's.
        core_ok(unsafe {
            cpb_core_drop_admission_request(self.network.devices[LAMP].core, number.as_ptr(), number.len())
        });
        self.code_is(exchange, "REFUSED");
    }

    fn notice(&self) -> Option<MembershipNoticeFields> {
        // SAFETY: the host is live, and the structure is the one to fill.
        polled(|notice| unsafe { cpb_membership_host_poll_notice(self.host, notice) })
    }

    fn phone_is_suspended(&self) -> bool {
        let mut state: cpb_ffi::core_api::CoreStateFields = empty();
        // SAFETY: the core is live and the structure is the test's.
        core_ok(unsafe { cpb_core_get_state(self.network.devices[PHONE].core, &raw mut state) });
        state.suspended
    }
}

fn origin_of(host: *const MembershipHostHandle, number: &[u8]) -> Option<CodeOriginFields> {
    // SAFETY: the host is live, and the structure is the one to fill.
    polled(|origin| unsafe { cpb_membership_host_get_origin(host, number.as_ptr(), number.len(), origin) })
}

#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn a_code_of_the_host_brings_the_new_device() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let (exchange, code) = group.code_of_the_host();
    group.code_is(exchange, "OPEN");
    group.bootstrap(door, &code);
    group.came_with(door, exchange, "OBTAINED");
}

/// The application gives each event to both functions, which the header tells it not to do.
#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn an_event_given_to_both_functions_is_taken_once() {
    let mut group = Group::new();
    group.network.devices[LAMP].gives_events_to_both = true;
    let door = group.network.add_new_device();
    let (exchange, code) = group.code_of_the_host();
    group.bootstrap(door, &code);
    group.came_with(door, exchange, "OBTAINED");
    assert!(group.network.devices[LAMP].log().is_empty());
}

/// The application tells the host of none or of more admission requests than the core holds.
#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn another_number_of_admission_requests_loses_no_device_that_waits() {
    for told in [0, CORE_LIMITS.max_admission_requests + 1] {
        let mut group = Group::new();
        let door = group.network.add_new_device();
        let (exchange, code) = group.code_of_the_host();
        group.bootstrap(door, &code);
        let (_memory, host) = new_host(&MembershipHostConfigFields { max_admission_requests: told, ..host_config() });
        let phone = group.network.devices[PHONE].reference;
        // SAFETY: the host is live and the pointers are to values of the test.
        ok(unsafe {
            cpb_membership_host_load_record(host, &raw const phone, group.record.as_ptr(), group.record.len())
        });
        group.host = host;
        group.network.devices[LAMP].host = host;
        group.came_with(door, exchange, "OBTAINED");
    }
}

/// The application tells the host of more admission requests than the core has room for.
#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn a_code_that_the_core_has_no_room_for_waits_for_the_decision_on_another() {
    let mut group = Group::new();
    let config =
        MembershipHostConfigFields { max_admission_requests: CORE_LIMITS.max_admission_requests + 1, ..host_config() };
    let (_memory, host) = new_host(&config);
    group.host = host;
    group.network.devices[LAMP].host = host;
    let (door, window) = (group.network.add_new_device(), group.network.add_new_device());
    let speaker = &group.network.devices[SPEAKER];
    // SAFETY: the handles are live.
    ok(unsafe { cpb_protocols_define_membership_request(speaker.protocols, speaker.core, 1) });
    let mut exchanges = Vec::new();
    for (asker, new_device) in [(PHONE, door), (SPEAKER, window)] {
        group.asker = asker;
        let member = group.network.devices[asker].reference;
        // SAFETY: the host is live and the pointer is to a value of the test.
        ok(unsafe { cpb_membership_host_allow(host, &raw const member, true, true) });
        let (exchange, code) = group.code_of_the_host();
        group.bootstrap(new_device, &code);
        exchanges.push(exchange);
    }
    // The speaker asks: its code is open, and the core holds the door alone.
    group.code_is(exchanges[1], "OPEN");
    let number = group.number_of_the_code_of(door);
    group.asker = PHONE;
    group.code_is(exchanges[0], "AWAITING_DECISION");
    assert!(origin_of(group.host, &number).is_some());
}

#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn a_code_of_the_new_device_brings_it() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let (mut code, mut length) = (vec![0; CODE_CAPACITY], 0);
    // SAFETY: the core is live and the pointers are to values of the test.
    core_ok(unsafe {
        let new_core = group.network.devices[door].core;
        cpb_core_issue_device_bootstrapping_code(new_core, code.as_mut_ptr(), CODE_CAPACITY, &raw mut length)
    });
    code.truncate(length);
    // SAFETY: as above.
    let (exchange, body) = group.ask(&|protocols, core, now, host, exchange| unsafe {
        cpb_protocols_send_device_code(protocols, core, now, host, code.as_ptr(), code.len(), exchange)
    });
    assert!(body.is_empty());
    group.bootstrap(door, &code);
    group.came_with(door, exchange, "CONVEYED");
}

#[test]
#[cfg_attr(miri, ignore = "the bootstrapping of a device takes many minutes under Miri")]
fn a_short_code_brings_the_new_device() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let new_core = group.network.devices[door].core;
    let (mut digits, mut length) = ([0; 32], 0);
    // SAFETY: the core is live and the pointers are to values of the test.
    core_ok(unsafe {
        cpb_core_issue_short_code(new_core, ITERATIONS, digits.as_mut_ptr(), digits.len(), &raw mut length)
    });
    // The text ends in a NUL, which is not one of the digits.
    let count = digits.iter().position(|digit| *digit == 0).unwrap_or(length);
    group.run();
    let now = group.network.now;
    // SAFETY: as above.
    let (exchange, body) = group.ask(&|protocols, core, now, host, exchange| unsafe {
        cpb_protocols_send_short_code(protocols, core, now, host, digits.as_ptr(), count, exchange)
    });
    assert!(body.is_empty());
    // SAFETY: as above.
    core_ok(unsafe { cpb_core_open_short_code_window(new_core, now, CODE_SECONDS, NAME.as_ptr(), NAME.len()) });
    group.run();
    group.came_with(door, exchange, "CONVEYED");
}

/// Under Miri this pair of devices alone runs an object and the messages that need no new device.
#[test]
fn an_object_is_read_a_code_ends_and_a_member_that_leaves_can_stay() {
    let mut network = takes_objects(Network::new());
    an_object_is_offered_and_read(&mut network);
    let mut group = Group::over(network);
    let (exchange, _) = group.code_of_the_host();
    let lamp = group.network.devices[LAMP].core;
    group.network.now += u64::from(CODE_SECONDS) * 1000 + 1;
    // SAFETY: the core is live.
    core_ok(unsafe { cpb_core_handle_timeout(lamp, group.network.now) });
    group.code_is(exchange, "EXPIRED");

    // SAFETY: the handles are live and the pointers are to values of the test.
    let (_, body) = group.ask(&|protocols, core, now, host, exchange| unsafe {
        cpb_protocols_send_leave(protocols, core, now, host, exchange)
    });
    assert!(body.is_empty() && group.phone_is_suspended());
    let notice = group.notice().unwrap();
    let phone = group.network.devices[PHONE].reference;
    assert_eq!(notice.kind, enumerated("CPB_MEMBERSHIP_NOTICE_LEAVING"));
    assert!(same_device(&notice.member, &phone) && group.notice().is_none());
    let (protocols, core, _, now) = group.network.at(LAMP);
    // SAFETY: as above.
    ok(unsafe { cpb_membership_host_keep_member(group.host, protocols, core, now, &raw const phone) });
    group.run();
    assert!(!group.phone_is_suspended());
}

#[test]
#[cfg_attr(miri, ignore = "devices of its own take many minutes under Miri")]
fn a_record_that_is_not_stored_is_answered_with_an_error() {
    let mut group = Group::new();
    // SAFETY: the handles are live and the pointers are to values of the test.
    let exchange = group.send(&|protocols, core, now, host, exchange| unsafe {
        cpb_protocols_request_code(protocols, core, now, host, exchange)
    });
    group.network.run();
    let (protocols, core, _, now) = group.network.at(LAMP);
    let event = group.network.devices[LAMP].event();
    let (mut member, mut length, mut record) = (NO_DEVICE, 0, [NOT_ZERO; MAX_MEMBERSHIP_RECORD_LENGTH]);
    // SAFETY: as above; the kind of the only event names the member.
    unsafe {
        let request = event.detail.request.request;
        ok(cpb_membership_host_take_request(group.host, protocols, core, now, request));
        let small = record.len() - 1;
        let (to, place) = (&raw mut member, record.as_mut_ptr());
        check(cpb_membership_host_poll_record(group.host, to, place, small, &raw mut length), S::BufferTooSmall);
    }
    assert_eq!((member.length, length, record[0]), (0, 0, NOT_ZERO), "nothing is written into a small buffer");
    assert!(group.store_record(false), "the record is still there");
    group.network.run();
    let event = group.network.devices[PHONE].event();
    assert_eq!(numbers(event.exchange), numbers(exchange));
    // SAFETY: as above.
    let ended = unsafe { event.detail.exchange_ended };
    assert_eq!(ended.outcome, enumerated("CPB_EXCHANGE_OUTCOME_ERROR"));
    assert_eq!(u32::from(ended.error_code), enumerated("CPB_EXCHANGE_ERROR_EXECUTION_FAILED"));
}

#[test]
fn a_state_of_a_code_is_read() {
    let mut state = 0;
    let read = |body: &[u8], place: *mut u32| {
        // SAFETY: the bytes are the test's and the place is null or the test's.
        unsafe { cpb_read_code_state(body.as_ptr(), body.len(), place) }
    };
    check(read(&[], &raw mut state), S::InvalidArgument);
    // A value of a later version is none that this one knows.
    for (body, name) in [(&[1][..], "OPEN"), (&[7, 1], "REVOKED"), (&[0], "UNKNOWN"), (&[u8::MAX], "UNKNOWN")] {
        ok(read(body, &raw mut state));
        assert_eq!(state, enumerated(&format!("CPB_CODE_STATE_{name}")));
    }
    check(read(&[1], null_mut()), S::InvalidArgument);
    // SAFETY: a null body with a length is refused.
    check(unsafe { cpb_read_code_state(null(), 1, &raw mut state) }, S::InvalidArgument);
}

#[test]
fn the_memory_of_a_host_is_checked_and_erased() {
    let size = cpb_membership_host_size(MAX_MEMBERS);
    assert!(cpb_membership_host_size(MAX_MEMBERS + 1) > size);
    let mut memory = Memory::new(size + 2 * MEMORY_ALIGNMENT);
    let start = memory.start();
    let mut host = null_mut();
    let init = |place: *mut *mut MembershipHostHandle, memory: *mut c_void, size, config| {
        // SAFETY: the memory has the bytes the case names, or is null; the rest are values of the test.
        unsafe { cpb_membership_host_init(place, memory, size, config) }
    };
    let config = host_config();
    let (place, good) = (&raw mut host, &raw const config);
    check(init(null_mut(), start, size, good), S::InvalidArgument);
    check(init(place, null_mut(), size, good), S::InvalidArgument);
    check(init(place, start.wrapping_byte_add(1), size, good), S::MisalignedMemory);
    check(init(place, start, size - 1, good), S::MemoryTooSmall);
    check(init(place, start, size, null()), S::InvalidArgument);
    let small = MembershipHostConfigFields { struct_size: config.struct_size - 1, ..config };
    check(init(place, start, size, &raw const small), S::InvalidArgument);
    let many = MembershipHostConfigFields { max_members: u32::MAX, ..config };
    check(init(place, start, size, &raw const many), S::MemoryTooSmall);
    assert!(memory.bytes_from(0).iter().all(|byte| *byte == NOT_ZERO), "nothing is written before the checks");
    let no_time = MembershipHostConfigFields { code_seconds: 0, ..config };
    check(init(place, start, size, &raw const no_time), S::InvalidArgument);
    ok(init(place, start, size, good));
    assert_eq!(host.cast(), start);
    // SAFETY: the host is live, and then wiped.
    unsafe {
        ok(cpb_membership_host_allow(host, &raw const SOMEONE, true, false));
        ok(cpb_membership_host_wipe(host));
    }
    let left = memory.bytes_from(0);
    assert!(left[size_of::<u32>()..size].iter().all(|byte| *byte == 0), "the wipe erases the host");
    assert!(left[size..].iter().all(|byte| *byte == NOT_ZERO), "nothing is written past the size");
}

#[test]
fn the_memory_of_a_host_needs_no_byte_written_before() {
    let size = cpb_membership_host_size(MAX_MEMBERS);
    let mut memory = vec![MaybeUninit::<Block>::uninit(); size.div_ceil(MEMORY_ALIGNMENT)];
    let (config, mut host) = (host_config(), null_mut());
    // SAFETY: the memory is aligned, has `size` bytes and outlives the host; the wipe writes them all.
    unsafe {
        let start: *mut c_void = memory.as_mut_ptr().cast();
        ok(cpb_membership_host_init(&raw mut host, start, size, &raw const config));
        ok(cpb_membership_host_allow(host, &raw const SOMEONE, true, true));
        ok(cpb_membership_host_wipe(host));
        let wiped = core::slice::from_raw_parts(start.cast::<u8>(), size);
        assert!(wiped[size_of::<u32>()..].iter().all(|byte| *byte == 0));
    }
}

/// What each function gives for a host behind `host`, with arguments that are otherwise valid.
fn each_function_of(
    host: *mut MembershipHostHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
) -> Vec<(&'static str, u32)> {
    let (mut member, mut length, mut is_taken) = (NO_DEVICE, 0, false);
    let mut record = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
    let (mut origin, mut notice): (CodeOriginFields, MembershipNoticeFields) = (empty(), empty());
    let event = empty();
    let someone = &raw const SOMEONE;
    // SAFETY: the handles are live, or those the case names; the pointers are to values of this function.
    unsafe {
        let (to, place) = (&raw mut member, record.as_mut_ptr());
        vec![
            ("load_record", cpb_membership_host_load_record(host, someone, place, record.len())),
            ("allow", cpb_membership_host_allow(host, someone, true, true)),
            (
                "handle_event",
                cpb_membership_host_handle_event(host, protocols, core, 0, &raw const event, &raw mut is_taken),
            ),
            ("take_request", cpb_membership_host_take_request(host, protocols, core, 0, 0)),
            ("poll_record", cpb_membership_host_poll_record(host, to, place, record.len(), &raw mut length)),
            ("record_stored", cpb_membership_host_record_stored(host, protocols, core, 0, someone, true)),
            ("get_origin", cpb_membership_host_get_origin(host, NO_CODE.as_ptr(), NO_CODE.len(), &raw mut origin)),
            ("poll_notice", cpb_membership_host_poll_notice(host, &raw mut notice)),
            ("keep_member", cpb_membership_host_keep_member(host, protocols, core, 0, someone)),
            ("wipe", cpb_membership_host_wipe(host)),
        ]
    }
}

#[test]
fn a_host_that_is_null_misaligned_unmade_or_wiped_is_refused_by_every_function() {
    let (_core_memory, core) = new_core(LAMP);
    let (_protocols_memory, protocols) = new_protocols(core);
    let (_memory, host) = new_host(&host_config());
    let mut unmade = Memory::new(size_of::<u64>());
    // SAFETY: the host is live.
    ok(unsafe { cpb_membership_host_wipe(host) });
    for (handle, expected) in [
        (null_mut(), S::InvalidArgument),
        (host.wrapping_byte_add(1), S::InvalidArgument),
        (unmade.start().cast(), S::InvalidArgument),
        (host, S::WrongState),
    ] {
        for (name, status) in each_function_of(handle, protocols, core) {
            assert_eq!(S::from_value(status), Some(expected), "{name}");
        }
    }
}

#[test]
fn the_pointers_of_a_host_are_checked() {
    let (_memory, host) = new_host(&host_config());
    let (mut member, mut length, mut record) = (NO_DEVICE, 0, [0; MAX_MEMBERSHIP_RECORD_LENGTH]);
    let unreadable = KeyReferenceFields { length: 65, ..SOMEONE };
    let mut origin: CodeOriginFields = empty();
    let mut small: MembershipNoticeFields = empty();
    small.struct_size -= 1;
    // SAFETY: the host is live; each pointer is null or to a value of the test.
    unsafe {
        check(cpb_membership_host_allow(host, null(), true, true), S::InvalidArgument);
        check(cpb_membership_host_allow(host, &raw const unreadable, true, true), S::InvalidArgument);
        check(cpb_membership_host_load_record(host, &raw const SOMEONE, null(), 1), S::InvalidArgument);
        let (place, capacity) = (record.as_mut_ptr(), record.len());
        for (member, place, length) in [
            (null_mut(), place, &raw mut length),
            (&raw mut member, null_mut(), &raw mut length),
            (&raw mut member, place, null_mut()),
        ] {
            check(cpb_membership_host_poll_record(host, member, place, capacity, length), S::InvalidArgument);
        }
        let number = NO_CODE.as_ptr();
        check(cpb_membership_host_get_origin(host, null(), NO_CODE.len(), &raw mut origin), S::InvalidArgument);
        check(cpb_membership_host_get_origin(host, number, NO_CODE.len(), null_mut()), S::InvalidArgument);
        check(cpb_membership_host_get_origin(host, number, NO_CODE.len(), &raw mut origin), S::Empty);
        check(cpb_membership_host_poll_notice(host, &raw mut small), S::InvalidArgument);
        check(cpb_membership_host_poll_notice(host, null_mut()), S::InvalidArgument);
    }
}

#[test]
#[cfg_attr(miri, ignore = "devices of its own take many minutes under Miri")]
fn what_the_phone_sends_is_checked() {
    let group = Group::new();
    let (protocols, core, host, now) = group.network.at(PHONE);
    let (host, mut exchange) = (&raw const host, NO_EXCHANGE);
    let place = &raw mut exchange;
    let bytes = [0_u8; 8];
    let (bytes, digits, length) = (bytes.as_ptr(), bytes.as_ptr().cast::<c_char>(), bytes.len());
    // SAFETY: the handles are live; each pointer is null or to a value of the test.
    unsafe {
        check(cpb_protocols_send_device_code(protocols, core, now, host, null(), 1, place), S::InvalidArgument);
        check(cpb_protocols_send_device_code(protocols, core, now, null(), bytes, length, place), S::InvalidArgument);
        check(
            cpb_protocols_send_device_code(protocols, core, now, host, bytes, length, null_mut()),
            S::InvalidArgument,
        );
        check(cpb_protocols_send_short_code(protocols, core, now, host, null(), 1, place), S::InvalidArgument);
        check(cpb_protocols_send_short_code(protocols, core, now, host, digits, length, place), S::InvalidArgument);
        let (zeros, count) = (c"00000000", c"00000000".count_bytes());
        check(
            cpb_protocols_send_short_code(protocols, core, now, host, zeros.as_ptr(), count, place),
            S::InvalidArgument,
        );
        check(cpb_protocols_request_code(protocols, core, now, null(), place), S::InvalidArgument);
        check(cpb_protocols_request_code_state(protocols, core, now, host, null(), place), S::InvalidArgument);
        check(cpb_protocols_send_leave(protocols, core, now, host, null_mut()), S::InvalidArgument);
    }
    assert_eq!(group.network.lose_messages_of(PHONE), 0, "nothing is sent");
    assert_eq!(defined("CPB_MAX_MEMBERSHIP_RECORD_LENGTH"), u32::try_from(MAX_MEMBERSHIP_RECORD_LENGTH).unwrap());
}
