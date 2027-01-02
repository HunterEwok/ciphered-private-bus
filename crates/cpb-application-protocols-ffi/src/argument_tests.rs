// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the exported functions refuse: null and misaligned pointers, structures that are too small,
//! memory that does not serve, protocols that were wiped, and values that name nothing.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each call of an exported function passes the pointers of the test")]

use core::any::Any;
use core::cell::RefCell;
use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};

use cpb_application_protocols::{ECHO, LogCause};
use cpb_ffi::core_api::{CoreHandle, EventFields, KeyReferenceFields, LentBytes, MEMORY_ALIGNMENT, cpb_core_wipe};

use crate::ProtocolsStatus;
use crate::application_data_api::*;
use crate::device_tests::*;
use crate::exchange_api::*;
use crate::membership_api::*;
use crate::memory::ProtocolsHandle;
use crate::object_api::*;
use crate::setup_api::*;
use crate::standard_api::*;
use crate::status::log_cause;
use crate::structures::*;
use crate::tests::enumerated;

const NAME: ExchangeIdFields = ExchangeIdFields { boot_count: 1, exchange_number: 1 };
const OBJECT: ObjectHashFields = ObjectHashFields { length: 32, bytes: [7; 64] };
const DEVICE: KeyReferenceFields = KeyReferenceFields { length: 32, bytes: [7; 64] };

/// A pointer that is not aligned to any type with an alignment.
fn misaligned<T>(place: *mut T) -> *mut T {
    place.wrapping_byte_add(1)
}

/// A call with the handles `(protocols, core)`.
type Call = fn(*mut ProtocolsHandle, *mut CoreHandle) -> u32;

/// Each function that takes protocols, with arguments that are otherwise valid.
fn calls() -> Vec<(&'static str, Call)> {
    macro_rules! calls {
        ($($name:ident($protocols:ident, $core:ident $(, $argument:expr)*);)*) => {
            vec![$((
                stringify!($name),
                // SAFETY: the handles are those of the test, null or wiped, and the pointers are to values
                // of the call.
                |$protocols, $core| { let _ = $core; unsafe { $name($protocols, $($argument),*) } },
            )),*]
        };
    }
    calls! {
        cpb_protocols_wipe(protocols, core);
        cpb_protocols_last_core_status(protocols, core, out(0_u32));
        cpb_protocols_define_protocol(protocols, core, core, given(empty()));
        cpb_protocols_set_taken_from(protocols, core, ECHO, given(DEVICE), true);
        cpb_protocols_set_diagnostics_mode(protocols, core, 0);
        cpb_protocols_forget_device(protocols, core, core, given(DEVICE));
        cpb_protocols_handle_event(protocols, core, core, 0, given(empty::<EventFields>()), out(false));
        cpb_protocols_advance(protocols, core, core, 0);
        cpb_protocols_poll_event(protocols, core, out(empty::<ProtocolsEventFields>()));
        cpb_protocols_poll_log(protocols, core, out(empty::<ProtocolsLogRecordFields>()));
        cpb_protocols_send_request(protocols, core, core, 0, given(DEVICE), LOCK, 1, null(), 0, out(NAME));
        cpb_protocols_repeat_request(protocols, core, core, 0, given(NAME), out(0_u32));
        cpb_protocols_stop_waiting(protocols, core, core, 0, given(NAME), out(empty::<UnknownFields>()));
        cpb_protocols_get_request_message(protocols, core, given(NAME), out(nothing()));
        cpb_protocols_resume_request(protocols, core, core, 0, given(DEVICE), LOCK, null(), 0, out(NAME));
        cpb_protocols_get_longest_request_body(protocols, core, out(0_usize));
        cpb_protocols_get_request_body(protocols, core, 0, out(nothing()));
        cpb_protocols_send_response(protocols, core, core, 0, 0, null(), 0, out(false));
        cpb_protocols_send_error(protocols, core, core, 0, 0, 1, null());
        cpb_protocols_send_notification(protocols, core, core, 0, given(DEVICE), LOCK, null(), 0, out(NAME));
        cpb_protocols_repeat_notification(protocols, core, core, 0, given(NAME));
        cpb_protocols_define_echo(protocols, core, core, true);
        cpb_protocols_send_echo(protocols, core, core, 0, given(DEVICE), null(), 0, out(NAME));
        cpb_protocols_define_device_description(protocols, core, core, true, 1, 0, 0);
        cpb_protocols_set_description_texts(protocols, core, null(), null(), null());
        cpb_protocols_set_device_kind(protocols, core, 0, null(), null());
        cpb_protocols_request_description(protocols, core, core, 0, given(DEVICE), 1, null(), 0, out(NAME));
        cpb_protocols_send_description(protocols, core, core, 0, given(DEVICE), out(NAME));
        cpb_protocols_define_transfer_receipt(protocols, core, core, true);
        cpb_protocols_open_transfer(protocols, core, core, 0, given(DEVICE), 1, FILES, out(transfer_name()));
        cpb_protocols_get_notification_transfer(protocols, core, given(NAME), out(transfer_name()));
        cpb_protocols_request_receipt(protocols, core, core, 0, given(DEVICE), given(transfer_name()), out(NAME));
        cpb_protocols_discard_transfer(protocols, core, core, 0, given(DEVICE), 1);
        cpb_protocols_define_object_transfer(protocols, core, core, true, 1);
        cpb_protocols_send_object_offer(protocols, core, core, 0, given(DEVICE), given(empty()), out(NAME));
        cpb_protocols_read_object_request(protocols, core, 0, out(empty::<ObjectRequestFields>()));
        cpb_protocols_answer_object_offer(protocols, core, core, 0, 0, 1);
        cpb_protocols_send_object_range(protocols, core, core, 0, 0, 0, null(), 0, out(0), out(false));
        cpb_protocols_take_object_result(protocols, core, core, 0, 0, out(OBJECT), out(0));
        cpb_protocols_send_object_result(protocols, core, core, 0, given(DEVICE), given(OBJECT), 1, out(NAME));
        cpb_protocols_get_application_data_state(protocols, core, core, 0, null(), 0, out(0), out(empty()));
        cpb_protocols_define_membership_request(protocols, core, core, 1);
        cpb_protocols_send_device_code(protocols, core, core, 0, given(DEVICE), given(0), 1, out(NAME));
        cpb_protocols_send_short_code(protocols, core, core, 0, given(DEVICE), given(0), 1, out(NAME));
        cpb_protocols_request_code(protocols, core, core, 0, given(DEVICE), out(NAME));
        cpb_protocols_request_code_state(protocols, core, core, 0, given(DEVICE), given(NAME), out(NAME));
        cpb_protocols_send_leave(protocols, core, core, 0, given(DEVICE), out(NAME));
    }
}

/// The values the calls point to, which live until the test ends.
struct Kept(Vec<*mut dyn Any>);

impl Drop for Kept {
    fn drop(&mut self) {
        for value in self.0.drain(..) {
            // SAFETY: `out` made it with `Box::into_raw`, and the test that used it is over.
            drop(unsafe { Box::from_raw(value) });
        }
    }
}

thread_local! {
    static KEPT: RefCell<Kept> = const { RefCell::new(Kept(Vec::new())) };
}

/// A place for an output of a call, until the test ends.
fn out<T: 'static>(value: T) -> *mut T {
    let place = Box::into_raw(Box::new(value));
    KEPT.with_borrow_mut(|kept| kept.0.push(place));
    place
}

/// A value for an input of a call, until the test ends.
fn given<T: 'static>(value: T) -> *const T {
    out(value)
}

fn nothing() -> LentBytes {
    LentBytes { bytes: null(), length: 0 }
}

fn transfer_name() -> TransferNameFields {
    TransferNameFields { boot_count: 1, group_state_number: 1, transfer_number: 1 }
}

#[test]
fn a_handle_that_is_null_misaligned_unmade_or_wiped_is_refused_by_every_function() {
    let (_core_memory, core) = new_core(LAMP);
    let (memory, protocols) = new_protocols(core);
    let mut unmade = Memory::new(size_of::<u64>());
    // SAFETY: the handle is live.
    ok(unsafe { cpb_protocols_wipe(protocols) });
    let left = memory.bytes_from(0);
    assert_eq!(left[..size_of::<u32>()], u32::from_be_bytes(*b"WIPE").to_ne_bytes());
    assert!(
        left[size_of::<u32>()..size_of_config(given(config())).1].iter().all(|byte| *byte == 0),
        "everything else is erased"
    );
    let cases = [
        (null_mut(), ProtocolsStatus::InvalidArgument),
        (misaligned(protocols), ProtocolsStatus::InvalidArgument),
        (unmade.start().cast(), ProtocolsStatus::InvalidArgument),
        (protocols, ProtocolsStatus::WrongState),
    ];
    // The functions of the header that take no protocols, or make them.
    let others =
        ["memory_size", "init", "api_version", "status_text", "status_may_pass", "error_name", "entry", "log_record"];
    // Those with an object of their own, or with none, for Object Transfer and application data.
    let of_objects =
        ["hasher"; 4].len() + ["reading"; 8].len() + ["range_length", "offer_answer"].len() + ["data"; 4].len();
    // The host of Membership Request, and the state of a code.
    let of_membership = ["membership_host"; 11].len() + ["code_state", "code_note"].len();
    assert_eq!(calls().len() + others.len() + of_objects + of_membership, 86, "every function of the header");
    for (name, call) in calls() {
        for (handle, expected) in cases {
            assert_eq!(ProtocolsStatus::from_value(call(handle, core)), Some(expected), "{name}");
        }
    }
}

#[test]
fn the_memory_of_the_protocols_needs_no_byte_written_before() {
    let (_core_memory, core) = new_core(LAMP);
    let size = size_of_config(given(config())).1;
    let mut memory = vec![MaybeUninit::<Block>::uninit(); size.div_ceil(MEMORY_ALIGNMENT)];
    let start: *mut c_void = memory.as_mut_ptr().cast();
    let config = config();
    let mut protocols = null_mut();
    // SAFETY: the memory is aligned, has `size` bytes and outlives the protocols.
    unsafe {
        ok(cpb_protocols_init(&raw mut protocols, start, size, &raw const config, core));
        ok(cpb_protocols_wipe(protocols));
    }
    // SAFETY: the wipe wrote every byte of the `size` bytes given.
    let wiped = unsafe { core::slice::from_raw_parts(start.cast::<u8>(), size) };
    assert!(wiped[size_of::<u32>()..].iter().all(|byte| *byte == 0));
}

#[test]
fn a_core_that_is_null_or_wiped_is_refused_by_every_function_that_uses_it() {
    let (_core_memory, core) = new_core(LAMP);
    let (_memory, protocols) = new_protocols(core);
    // SAFETY: the core is live.
    unsafe { cpb_core_wipe(core) };
    let without_core = [
        "wipe",
        "last_core_status",
        "set_taken_from",
        "set_diagnostics_mode",
        "poll_event",
        "poll_log",
        "get_request_message",
        "get_longest_request_body",
        "get_request_body",
        "set_description_texts",
        "set_device_kind",
        "get_notification_transfer",
        "read_object_request",
    ];
    for (name, call) in calls() {
        if without_core.contains(&name.trim_start_matches("cpb_protocols_")) {
            continue;
        }
        for (core, expected) in [(null_mut(), ProtocolsStatus::InvalidArgument), (core, ProtocolsStatus::CoreRefused)] {
            assert_eq!(ProtocolsStatus::from_value(call(protocols, core)), Some(expected), "{name}");
        }
    }
}

/// The memory size of a configuration, with its status.
fn size_of_config(config: *const ConfigFields) -> (u32, usize) {
    let mut size = 0;
    // SAFETY: the test passes null, a misaligned pointer or a configuration of its own.
    let status = unsafe { cpb_protocols_memory_size(config, &raw mut size) };
    (status, size)
}

#[test]
fn the_memory_is_checked_before_it_is_used() {
    let (_core_memory, core) = new_core(LAMP);
    let good = config();
    let (status, size) = size_of_config(&raw const good);
    ok(status);
    let mut memory = Memory::new(size + 2 * MEMORY_ALIGNMENT);
    let start = memory.start();
    let mut protocols = null_mut();
    let mut init = |memory, size, config: *const ConfigFields, core| {
        // SAFETY: the memory has the bytes the case names, or is null; the rest are values of the test.
        unsafe { cpb_protocols_init(&raw mut protocols, memory, size, config, core) }
    };
    check(init(null_mut(), size, &raw const good, core), ProtocolsStatus::InvalidArgument);
    check(init(misaligned(start), size, &raw const good, core), ProtocolsStatus::MisalignedMemory);
    check(init(start, size - 1, &raw const good, core), ProtocolsStatus::MemoryTooSmall);
    check(init(start, usize::MAX, &raw const good, core), ProtocolsStatus::InvalidArgument);
    check(init(start, size, null(), core), ProtocolsStatus::InvalidArgument);
    check(init(start, size, &raw const good, null_mut()), ProtocolsStatus::InvalidArgument);
    let small = ConfigFields { struct_size: good.struct_size - 1, ..good };
    check(init(start, size, &raw const small, core), ProtocolsStatus::InvalidArgument);
    // SAFETY: a null output is refused before anything is written.
    let refused = unsafe { cpb_protocols_init(null_mut(), start, size, &raw const good, core) };
    check(refused, ProtocolsStatus::InvalidArgument);
    assert!(memory.bytes_from(0).iter().all(|byte| *byte == NOT_ZERO), "nothing is written before the checks");
    ok(init(start, size, &raw const good, core));
    assert_eq!(protocols.cast(), start);
    assert!(memory.bytes_from(size).iter().all(|byte| *byte == NOT_ZERO), "nothing is written past the size");
}

#[test]
fn a_configuration_that_no_memory_holds_is_refused() {
    let set: [fn(&mut LimitsFields); 13] = [
        |limits| limits.max_exchanges = u32::MAX,
        |limits| limits.longest_request_sent = u32::MAX,
        |limits| limits.max_outgoing_messages = u32::MAX,
        |limits| limits.longest_message_sent = u32::MAX,
        |limits| limits.max_incoming_messages = u32::MAX,
        |limits| limits.longest_message_taken = u32::MAX,
        |limits| limits.max_messages_per_sender = u32::MAX,
        |limits| limits.max_request_records = u32::MAX,
        |limits| limits.max_request_sources = u32::MAX,
        |limits| limits.max_remembered_transfers = u32::MAX,
        |limits| limits.max_protocols = u32::MAX,
        |limits| limits.max_exceptions = u32::MAX,
        |limits| limits.max_log_records = u32::MAX,
    ];
    let (_, usual) = size_of_config(given(config()));
    let mut all = config();
    for change in set {
        let mut one = config();
        change(&mut one.limits);
        change(&mut all.limits);
        let (status, size) = size_of_config(&raw const one);
        // One limit alone fits 64-bit addresses, and is felt in the size unless it only divides places.
        if status == ProtocolsStatus::Ok.value() {
            assert!(size >= usual);
        } else {
            check(status, ProtocolsStatus::MemoryTooSmall);
        }
    }
    check(size_of_config(&raw const all).0, ProtocolsStatus::MemoryTooSmall);
    check(size_of_config(null()).0, ProtocolsStatus::InvalidArgument);
    let good = config();
    check(size_of_config(misaligned((&raw const good).cast_mut())).0, ProtocolsStatus::InvalidArgument);
    // SAFETY: a null output is refused.
    check(unsafe { cpb_protocols_memory_size(&raw const good, null_mut()) }, ProtocolsStatus::InvalidArgument);
}

pub(crate) fn the_pointers_of_a_request_are_checked(network: &mut Network) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let body = [0_u8; 2];
    let mut exchange = NAME;
    let send = |responder: *const KeyReferenceFields, body: *const u8, length, exchange| {
        // SAFETY: the handles are live; each pointer is null, misaligned or to a value of the test, and
        // the length is refused where it is not that of the body.
        unsafe { cpb_protocols_send_request(protocols, core, now, responder, LOCK, 1, body, length, exchange) }
    };
    let good = &raw const lamp;
    check(send(null(), body.as_ptr(), 2, &raw mut exchange), ProtocolsStatus::InvalidArgument);
    check(send(good, null(), 2, &raw mut exchange), ProtocolsStatus::InvalidArgument);
    check(send(good, body.as_ptr(), usize::MAX, &raw mut exchange), ProtocolsStatus::InvalidArgument);
    check(send(good, body.as_ptr(), 2, null_mut()), ProtocolsStatus::InvalidArgument);
    check(send(good, body.as_ptr(), 2, misaligned(&raw mut exchange)), ProtocolsStatus::InvalidArgument);
    for length in [65, u8::MAX] {
        let unreadable = KeyReferenceFields { length, ..lamp };
        check(send(&raw const unreadable, null(), 0, &raw mut exchange), ProtocolsStatus::InvalidArgument);
    }
    let mut longest = 0;
    // SAFETY: the handle is live and the pointer is to a value of the test.
    ok(unsafe { cpb_protocols_get_longest_request_body(protocols, &raw mut longest) });
    for packets in [0, u32::MAX] {
        // SAFETY: as above.
        let refused = unsafe {
            cpb_protocols_send_request(protocols, core, now, good, LOCK, packets, null(), 0, &raw mut exchange)
        };
        check(refused, ProtocolsStatus::InvalidArgument);
    }
    let long = vec![0_u8; longest.checked_add(1).unwrap()];
    check(send(good, long.as_ptr(), long.len(), &raw mut exchange), ProtocolsStatus::TooLong);
    ok(send(good, long.as_ptr(), longest, &raw mut exchange));
    // An array of numbers is aligned.
    let asked = [ECHO; 3];
    // SAFETY: as above.
    let refused = unsafe {
        let numbers = misaligned(asked.as_ptr().cast_mut()).cast_const();
        cpb_protocols_request_description(protocols, core, now, good, 1, numbers, 2, &raw mut exchange)
    };
    check(refused, ProtocolsStatus::InvalidArgument);
}

pub(crate) fn a_structure_of_a_later_version_keeps_the_bytes_that_are_not_known(network: &mut Network) {
    #[repr(C)]
    struct Later {
        event: ProtocolsEventFields,
        added: u64,
    }
    const ADDED: u64 = 0x5A5A_5A5A_5A5A_5A5A;
    let (protocols, core, lamp, now) = network.at(PHONE);
    let mut exchange = NAME;
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe { cpb_protocols_send_echo(protocols, core, now, &raw const lamp, null(), 0, &raw mut exchange) });
    network.run();
    let mut later = Later { event: empty(), added: ADDED };
    let size = u32::try_from(size_of::<Later>()).unwrap();
    let mut small: ProtocolsEventFields = empty();
    small.struct_size = small.struct_size.checked_sub(1).unwrap();
    // SAFETY: as above; the structure has the size it states.
    unsafe {
        let refused = cpb_protocols_poll_event(protocols, &raw mut small);
        check(refused, ProtocolsStatus::InvalidArgument);
        later.event.struct_size = size;
        ok(cpb_protocols_poll_event(protocols, (&raw mut later).cast()));
    }
    assert_eq!((later.event.struct_size, later.added), (size, ADDED));
    assert_eq!(later.event.kind, enumerated("CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED"));
}

#[test]
fn a_definition_whose_values_name_nothing_is_refused() {
    let (_core_memory, core) = new_core(LAMP);
    let (_memory, protocols) = new_protocols(core);
    let define = |definition: DefinitionFields| {
        // SAFETY: the handles are live; the definition outlives the protocols, as the header demands.
        unsafe { cpb_protocols_define_protocol(protocols, core, given(definition)) }
    };
    let good = DefinitionFields {
        number: LOCK,
        form: enumerated("CPB_PROTOCOL_FORM_REQUEST_RESPONSE"),
        private_name: c"com.example.lock".as_ptr(),
        longest_request: 1,
        longest_response: 1,
        mode: enumerated("CPB_REQUEST_MODE_IDEMPOTENT"),
        ..empty()
    };
    let past = |name| enumerated(name) + 1;
    for wrong in [
        DefinitionFields { form: 0, ..good },
        DefinitionFields { form: past("CPB_PROTOCOL_FORM_OTHER"), ..good },
        DefinitionFields { mode: enumerated("CPB_REQUEST_MODE_NOT_TOLD"), ..good },
        DefinitionFields { mode: past("CPB_REQUEST_MODE_AT_MOST_ONCE"), ..good },
        DefinitionFields { notifications: past("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH"), ..good },
        DefinitionFields { private_name: c"\xFF".as_ptr(), ..good },
        DefinitionFields { struct_size: good.struct_size - 1, ..good },
    ] {
        check(define(wrong), ProtocolsStatus::InvalidArgument);
    }
    check(define(DefinitionFields { private_name: null(), ..good }), ProtocolsStatus::InvalidDefinition);
    ok(define(good));
    // SAFETY: the handles are live.
    unsafe {
        let taken = past("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH");
        let refused = cpb_protocols_define_device_description(protocols, core, true, 1, taken, 1);
        check(refused, ProtocolsStatus::InvalidArgument);
        check(cpb_protocols_set_diagnostics_mode(protocols, u32::MAX), ProtocolsStatus::InvalidArgument);
        let long = [b'a'; 129].map(u8::cast_signed);
        let mut text = [0; 130];
        text[..129].copy_from_slice(&long);
        let text = text.map(i8::cast_unsigned);
        let refused = cpb_protocols_set_description_texts(protocols, text.as_ptr().cast(), null(), null());
        check(refused, ProtocolsStatus::TooLong);
    }
}

/// The fields that the header says are not read stay unwritten, which Miri finds if one is read.
#[test]
fn only_the_fields_that_a_definition_uses_are_read() {
    let (_core_memory, core) = new_core(LAMP);
    let (_memory, protocols) = new_protocols(core);
    let place = out(MaybeUninit::<DefinitionFields>::uninit()).cast::<DefinitionFields>();
    let files = out(MaybeUninit::<DefinitionFields>::uninit()).cast::<DefinitionFields>();
    let size = u32::try_from(size_of::<DefinitionFields>()).unwrap();
    // SAFETY: the handles are live; each field is written by itself in memory of the test, which
    // outlives the protocols.
    unsafe {
        (&raw mut (*place).struct_size).write(size);
        (&raw mut (*place).number).write(LOCK);
        (&raw mut (*place).form).write(enumerated("CPB_PROTOCOL_FORM_REQUEST_RESPONSE"));
        (&raw mut (*place).private_name).write(c"com.example.lock".as_ptr());
        (&raw mut (*place).longest_request).write(1);
        (&raw mut (*place).longest_response).write(1);
        (&raw mut (*place).mode).write(enumerated("CPB_REQUEST_MODE_IDEMPOTENT"));
        (&raw mut (*place).notifications).write(enumerated("CPB_NOTIFICATIONS_TAKEN_NONE"));
        ok(cpb_protocols_define_protocol(protocols, core, place));
        (&raw mut (*files).struct_size).write(size);
        (&raw mut (*files).number).write(FILES);
        (&raw mut (*files).form).write(enumerated("CPB_PROTOCOL_FORM_OTHER"));
        (&raw mut (*files).private_name).write(c"com.example.files".as_ptr());
        (&raw mut (*files).longest_transfer).write(1);
        ok(cpb_protocols_define_protocol(protocols, core, files));
    }
}

#[test]
fn a_kind_of_device_that_cannot_be_stated_is_refused() {
    let (_core_memory, core) = new_core(LAMP);
    let (_memory, protocols) = new_protocols(core);
    // SAFETY: the handle is live and the texts end in a NUL.
    let set = |os_name: &CStr, os_version: &CStr| unsafe {
        cpb_protocols_set_device_kind(protocols, 0x0083, os_name.as_ptr(), os_version.as_ptr())
    };
    let longest = c"0123456789abcdef0123456789abcdef";
    let too_long = c"0123456789abcdef0123456789abcdef0";
    ok(set(longest, longest));
    check(set(too_long, c""), ProtocolsStatus::TooLong);
    check(set(c"", too_long), ProtocolsStatus::TooLong);
    check(set(c"Linux", c""), ProtocolsStatus::InvalidArgument);
    check(set(c"\xFF", c""), ProtocolsStatus::InvalidArgument);
    check(set(c"", c"\xFF"), ProtocolsStatus::InvalidArgument);
}

/// Describes a record into `capacity` characters: the status, the length told and the text.
fn describe(record: *const ProtocolsLogRecordFields, capacity: usize) -> (u32, usize, String) {
    let mut text = vec![b'#'; capacity.checked_add(1).unwrap()];
    let mut length = 0;
    // SAFETY: the record is null or the test's; the text has more bytes than the capacity.
    let status = unsafe {
        let start = text.as_mut_ptr().cast::<c_char>();
        cpb_describe_protocols_log_record(record, start, capacity, &raw mut length)
    };
    assert_eq!(text[capacity], b'#', "nothing is written past the capacity");
    let text = CStr::from_bytes_until_nul(&text).map_or(String::new(), |text| text.to_str().unwrap().to_owned());
    (status, length, text)
}

/// More characters than any description has.
const ROOM: usize = 1024;

#[test]
fn a_log_record_is_described_in_words() {
    let record = ProtocolsLogRecordFields {
        cause: log_cause(LogCause::AnsweredWithError),
        device: DEVICE,
        protocol: LOCK,
        exchange_known: true,
        exchange: NAME,
        error_code: 5,
        time: 77,
        ..empty()
    };
    let (status, length, text) = describe(&raw const record, ROOM);
    ok(status);
    assert_eq!(length, text.len());
    assert!(text.contains("busy") && text.contains("77"), "{text}");
    let (status, exact, _) = describe(&raw const record, length);
    check(status, ProtocolsStatus::BufferTooSmall);
    assert_eq!(exact, length + 1);
    let (status, _, again) = describe(&raw const record, exact);
    ok(status);
    assert_eq!(again, text);

    let of_core = ProtocolsLogRecordFields { error_code: 0, core_status: 2, exchange_known: false, ..record };
    let (status, _, text) = describe(&raw const of_core, ROOM);
    ok(status);
    assert!(!text.contains("busy"), "{text}");
    for wrong in [
        ProtocolsLogRecordFields { cause: 0, ..record },
        ProtocolsLogRecordFields { core_status: u32::MAX, ..record },
        ProtocolsLogRecordFields { device: KeyReferenceFields { length: 65, ..DEVICE }, ..record },
        ProtocolsLogRecordFields { struct_size: record.struct_size - 1, ..record },
    ] {
        check(describe(&raw const wrong, ROOM).0, ProtocolsStatus::InvalidArgument);
    }
    check(describe(null(), ROOM).0, ProtocolsStatus::InvalidArgument);
    let mut length = 0;
    // SAFETY: a null text with a capacity, and a null length, are refused; a capacity of 0 asks for the
    // length alone.
    unsafe {
        let refused = cpb_describe_protocols_log_record(&raw const record, null_mut(), 1, &raw mut length);
        check(refused, ProtocolsStatus::InvalidArgument);
        check(
            cpb_describe_protocols_log_record(&raw const record, null_mut(), 0, null_mut()),
            ProtocolsStatus::InvalidArgument,
        );
        let asked = cpb_describe_protocols_log_record(&raw const record, null_mut(), 0, &raw mut length);
        check(asked, ProtocolsStatus::BufferTooSmall);
    }
    assert_eq!(length, exact);
}

#[test]
fn an_entry_is_read_only_from_a_description() {
    let mut entry: EntryFields = empty();
    let mut description = DescriptionFields {
        manufacturer: nothing(),
        model: nothing(),
        software_version: nothing(),
        entries: nothing(),
        entry_count: 1,
        appearance: 0,
        os_name: nothing(),
        os_version: nothing(),
    };
    // SAFETY: each pointer is null or to a value of the test.
    unsafe {
        check(cpb_get_protocol_entry(null(), 0, &raw mut entry), ProtocolsStatus::InvalidArgument);
        check(cpb_get_protocol_entry(&raw const description, 0, null_mut()), ProtocolsStatus::InvalidArgument);
        check(cpb_get_protocol_entry(&raw const description, 0, &raw mut entry), ProtocolsStatus::Empty);
        description.entries.length = 1;
        check(cpb_get_protocol_entry(&raw const description, 0, &raw mut entry), ProtocolsStatus::InvalidArgument);
        // Bytes that are no entry give none.
        let cut = [0_u8; 1];
        description.entries.bytes = cut.as_ptr();
        check(cpb_get_protocol_entry(&raw const description, 0, &raw mut entry), ProtocolsStatus::Empty);
    }
}

/// The kind of the event names the member, which the detail alone does not know.
#[test]
fn the_detail_of_an_event_is_shown_by_its_name_only() {
    let event: ProtocolsEventFields = empty();
    assert!(format!("{event:?}").contains("detail: ProtocolsEventDetail"));
}
