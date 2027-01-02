// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Object Transfer and application data through the exported functions alone.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library", feature = "host"))]
#![allow(unsafe_code, reason = "each call of an exported function passes the pointers of the test")]

use core::ffi::c_void;
use core::ptr::{null, null_mut};

use cpb::codec::CipherSuite;
use cpb_application_protocols::{ApplicationData, ApplicationDataState, OBJECT_TRANSFER};
use cpb_ffi::core_api::{CoreHandle, LentBytes};

use crate::ProtocolsStatus as S;
use crate::application_data_api::*;
use crate::device_tests::*;
use crate::exchange_api::{cpb_protocols_send_error, cpb_protocols_send_response};
use crate::memory::ProtocolsHandle;
use crate::object_api::*;
use crate::structures::*;
use crate::tests::{defined, enumerated};

const NO_EXCHANGE: ExchangeIdFields = ExchangeIdFields { boot_count: 0, exchange_number: 0 };
const NO_OBJECT: ObjectHashFields = ObjectHashFields { length: 0, bytes: [0; 64] };
/// The object of the tests: longer than a range of three packets.
const OBJECT_LENGTH: u64 = 4000;
/// The parts in which the object is hashed.
const HASHED_AT_ONCE: usize = 1000;
/// A length longer than every object of the tests.
const LONG: u64 = OBJECT_LENGTH * 2;
/// The place for application data, and a value that does not fit into it.
const DATA_CAPACITY: usize = 200;
/// What a range in `packets` leaves for the object: 1024 bytes of each packet, without the header of the
/// form and that of the response.
const RANGE_OF_THREE_PACKETS: u32 = 3 * 1024 - 17;
const LAMP_NAME: &core::ffi::CStr = c"com.example.lamp";
const CHAT_NAME: &core::ffi::CStr = c"org.example.chat";
const SALT: [u8; 32] = [1; 32];
const ANOTHER_SALT: [u8; 32] = [2; 32];
const SUITE: u32 = 1;

fn content() -> Vec<u8> {
    (0..=250).cycle().take(OBJECT_LENGTH.try_into().unwrap()).collect()
}

fn hash_bytes(hash: &ObjectHashFields) -> Vec<u8> {
    hash.bytes[..usize::from(hash.length)].to_vec()
}

fn hash_of(content: &[u8]) -> ObjectHashFields {
    let mut memory = Memory::new(cpb_object_hasher_size());
    let (mut hasher, mut object) = (null_mut(), NO_OBJECT);
    // SAFETY: the pointers are to values of this function, and the memory outlives the hasher.
    unsafe {
        ok(cpb_object_hasher_init(&raw mut hasher, memory.start(), cpb_object_hasher_size(), SUITE));
        for part in content.chunks(HASHED_AT_ONCE) {
            ok(cpb_object_hasher_update(hasher, part.as_ptr(), part.len()));
        }
        ok(cpb_object_hasher_finish(hasher, &raw mut object));
        check(cpb_object_hasher_update(hasher, null(), 0), S::WrongState);
        check(cpb_object_hasher_finish(hasher, &raw mut object), S::WrongState);
    }
    let left = memory.bytes_from(size_of::<u32>());
    assert!(
        left[..cpb_object_hasher_size().checked_sub(size_of::<u32>()).unwrap()].iter().all(|byte| *byte == 0),
        "the finish erases the object"
    );
    object
}

/// The devices, which take ranges of three packets.
fn network() -> Network {
    takes_objects(Network::new())
}

pub(crate) fn takes_objects(network: Network) -> Network {
    for device in [LAMP, PHONE] {
        let (protocols, core, ..) = network.at(device);
        // SAFETY: the handles are live.
        ok(unsafe { cpb_protocols_define_object_transfer(protocols, core, true, RESPONSE_PACKETS) });
    }
    network
}

/// The request that `device` has to answer, and what it asks.
fn request_at(network: &Network, device: usize, operation: &str) -> (u64, ObjectRequestFields) {
    let event = network.devices[device].event();
    assert_eq!((event.kind, event.protocol), (enumerated("CPB_PROTOCOLS_EVENT_REQUEST"), OBJECT_TRANSFER));
    // SAFETY: the kind names the member.
    let request = unsafe { event.detail.request.request };
    let protocols = network.devices[device].protocols;
    // SAFETY: the handle is live, and the structure is the one to fill.
    let asked = polled(|place| unsafe { cpb_protocols_read_object_request(protocols, request, place) });
    let asked: ObjectRequestFields = asked.unwrap();
    assert_eq!(asked.operation, enumerated(&format!("CPB_OBJECT_OPERATION_{operation}")));
    (request, asked)
}

struct Reading {
    _memory: Memory,
    handle: *mut ObjectReadingHandle,
}

/// Begins to read `object`, with a length of it if one is known.
fn begin(network: &Network, object: &ObjectHashFields, greatest: u64, length: Option<u64>) -> (u32, Reading) {
    let (protocols, core, ..) = network.at(PHONE);
    let mut memory = Memory::new(cpb_object_reading_size());
    let mut handle = null_mut();
    let length = length.as_ref().map_or(null(), |length| &raw const *length);
    let size = cpb_object_reading_size();
    // SAFETY: the handles are live, and the memory outlives the reading.
    let status = unsafe {
        cpb_object_reading_init(&raw mut handle, memory.start(), size, protocols, core, object, greatest, length)
    };
    (status, Reading { _memory: memory, handle })
}

impl Reading {
    fn ask(&self, network: &Network, length: u32) -> u32 {
        let (protocols, core, lamp, now) = network.at(PHONE);
        let mut exchange = NO_EXCHANGE;
        let lamp = &raw const lamp;
        // SAFETY: the handles are live and the pointers are to values of this function.
        unsafe { cpb_object_reading_ask(self.handle, protocols, core, now, lamp, length, &raw mut exchange) }
    }

    /// What came of the range, from the next event of the phone.
    fn take(&self, network: &Network) -> ReadingStepFields {
        let event = network.devices[PHONE].event();
        // SAFETY: as above; the event is that of the last poll.
        polled(|step| unsafe { cpb_object_reading_take(self.handle, &raw const event, step) }).unwrap()
    }

    fn state(&self) -> ReadingStateFields {
        // SAFETY: as above.
        polled(|state| unsafe { cpb_object_reading_get_state(self.handle, state) }).unwrap()
    }
}

/// The lamp answers the read it has with the bytes of `object`.
fn give_range(network: &mut Network, object: &[u8]) -> (usize, bool) {
    network.run();
    let (request, asked) = request_at(network, LAMP, "READ");
    let (protocols, core, _, now) = network.at(LAMP);
    let from = usize::try_from(asked.offset).unwrap();
    let data = object.get(from..).unwrap_or(&[]);
    let length = u64::try_from(object.len()).unwrap();
    let (mut sent, mut taken) = (usize::MAX, false);
    // SAFETY: the handles are live and the pointers are to values of this function.
    ok(unsafe {
        cpb_protocols_send_object_range(
            protocols,
            core,
            now,
            request,
            length,
            data.as_ptr(),
            data.len(),
            &raw mut sent,
            &raw mut taken,
        )
    });
    network.run();
    assert_eq!(sent, if taken { data.len().min(asked.longest_data) } else { 0 });
    (sent, taken)
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own take many minutes under Miri, which runs one object in membership_tests.rs"
)]
fn an_object_is_offered_read_and_stored() {
    an_object_is_offered_and_read(&mut network());
}

pub(crate) fn an_object_is_offered_and_read(network: &mut Network) {
    let content = content();
    let object = hash_of(&content);
    let (protocols, core, phone, now) = network.at(LAMP);
    let offer = ObjectOfferFields {
        object,
        object_length: OBJECT_LENGTH,
        name: c"lamp \xC3\xA9".as_ptr(),
        media_type: c"text/plain".as_ptr(),
        ..empty()
    };
    let mut exchange = NO_EXCHANGE;
    let offered = (&raw const phone, &raw const offer);
    // SAFETY: the handles are live and the pointers are to values of the test.
    ok(unsafe { cpb_protocols_send_object_offer(protocols, core, now, offered.0, offered.1, &raw mut exchange) });
    network.run();
    let (request, asked) = request_at(network, PHONE, "OFFER");
    assert_eq!((hash_bytes(&asked.object), asked.object_length), (hash_bytes(&object), OBJECT_LENGTH));
    assert_eq!((text_of(asked.name), text_of(asked.media_type)), ("lamp \u{e9}".into(), "text/plain".into()));
    let (protocols, core, _, now) = network.at(PHONE);
    let noted = enumerated("CPB_OBJECT_OFFER_NOTED");
    // SAFETY: as above.
    unsafe {
        check(cpb_protocols_answer_object_offer(protocols, core, now, request, 0), S::InvalidArgument);
        ok(cpb_protocols_answer_object_offer(protocols, core, now, request, noted));
        check(cpb_protocols_answer_object_offer(protocols, core, now, request, noted), S::NotHeld);
    }
    network.run();
    let ended = network.devices[LAMP].event();
    // SAFETY: an exchange has ended.
    let response = bytes_of(unsafe { ended.detail.exchange_ended.response });
    let mut answer = 0;
    // SAFETY: as above.
    unsafe {
        ok(cpb_read_object_offer_answer(response.as_ptr(), response.len(), &raw mut answer));
        check(cpb_read_object_offer_answer(null(), 0, &raw mut answer), S::InvalidArgument);
    }
    assert_eq!(answer, noted);

    let (begun, reading) = begin(network, &object, u64::MAX, Some(asked.object_length));
    ok(begun);
    let range = cpb_object_range_length(RESPONSE_PACKETS);
    assert_eq!(range, RANGE_OF_THREE_PACKETS);
    let mut stored = Vec::new();
    for kind in ["PART", "WHOLE"] {
        ok(reading.ask(network, range));
        give_range(network, &content);
        let step = reading.take(network);
        assert_eq!(step.kind, enumerated(&format!("CPB_OBJECT_READING_{kind}")));
        assert_eq!(usize::try_from(step.offset).unwrap(), stored.len());
        stored.extend(bytes_of(step.data));
        let state = reading.state();
        assert_eq!((state.object_length_known, state.object_length), (true, OBJECT_LENGTH));
        assert_eq!(usize::try_from(state.offset).unwrap(), stored.len());
        assert_eq!(hash_bytes(&state.object), hash_bytes(&object));
    }
    assert_eq!(stored, content);
    check(reading.ask(network, range), S::AlreadyDecided);
    // SAFETY: the handle is live, and then wiped.
    unsafe {
        ok(cpb_object_reading_wipe(reading.handle));
        check(cpb_object_reading_wipe(reading.handle), S::WrongState);
    }
    send_and_take_result(network, &object);
}

fn send_and_take_result(network: &mut Network, object: &ObjectHashFields) {
    let (protocols, core, lamp, now) = network.at(PHONE);
    let stored = enumerated("CPB_OBJECT_RESULT_STORED");
    let mut exchange = NO_EXCHANGE;
    let (source, place) = (&raw const lamp, &raw mut exchange);
    // SAFETY: the handles are live and the pointers are to values of the test.
    unsafe {
        check(cpb_protocols_send_object_result(protocols, core, now, source, object, 0, place), S::InvalidArgument);
        ok(cpb_protocols_send_object_result(protocols, core, now, source, object, stored, place));
    }
    network.run();
    let (request, asked) = request_at(network, LAMP, "RESULT");
    assert_eq!((hash_bytes(&asked.object), asked.result), (hash_bytes(object), stored));
    let (protocols, core, _, now) = network.at(LAMP);
    let (mut of, mut result) = (NO_OBJECT, 0);
    // SAFETY: as above.
    ok(unsafe { cpb_protocols_take_object_result(protocols, core, now, request, &raw mut of, &raw mut result) });
    assert_eq!((hash_bytes(&of), result), (hash_bytes(object), stored));
    network.run();
    assert_eq!(network.devices[PHONE].event().kind, enumerated("CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED"));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own take many minutes under Miri, which runs one object in membership_tests.rs"
)]
fn a_reading_ends_with_each_of_its_steps() {
    let mut network = network();
    let content = content();
    let object = hash_of(&content);
    check(begin(&network, &object, OBJECT_LENGTH - 1, Some(OBJECT_LENGTH)).0, S::TooLong);
    check(begin(&network, &ObjectHashFields { length: 31, ..object }, OBJECT_LENGTH, None).0, S::InvalidArgument);
    let range = cpb_object_range_length(1);

    // Too long, as the first response says.
    let (begun, reading) = begin(&network, &object, OBJECT_LENGTH - 1, None);
    ok(begun);
    check(reading.ask(&network, 0), S::InvalidArgument);
    ok(reading.ask(&network, range));
    give_range(&mut network, &content);
    let step = reading.take(&network);
    assert_eq!((step.kind, step.object_length), (enumerated("CPB_OBJECT_READING_TOO_LONG"), OBJECT_LENGTH));

    // Another length than the offer stated.
    let reading = begin(&network, &object, LONG, Some(OBJECT_LENGTH + 1)).1;
    ok(reading.ask(&network, range));
    give_range(&mut network, &content);
    assert_eq!(reading.take(&network).kind, enumerated("CPB_OBJECT_READING_MISMATCH"));

    // Refused, and then an outcome of an exchange that is not that of the range.
    let reading = begin(&network, &object, LONG, None).1;
    ok(reading.ask(&network, range));
    network.run();
    let (request, _) = request_at(&network, LAMP, "READ");
    let (protocols, core, _, now) = network.at(LAMP);
    let not_available = u16::try_from(enumerated("CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE")).unwrap();
    // SAFETY: the handles are live.
    unsafe {
        let mut taken = false;
        let response = cpb_protocols_send_response(protocols, core, now, request, null(), 0, &raw mut taken);
        check(response, S::UnknownProtocol);
        ok(cpb_protocols_send_error(protocols, core, now, request, not_available, c"not for the phone".as_ptr()));
    }
    network.run();
    let event = network.devices[PHONE].event();
    // SAFETY: the handles are live, and the event is that of the last poll.
    let outcomes = [0, 1].map(|_| unsafe {
        // SAFETY: as above.
        assert!(bytes_of(event.detail.exchange_ended.diagnostic).is_empty());
        polled::<ReadingStepFields>(|step| cpb_object_reading_take(reading.handle, &raw const event, step)).unwrap()
    });
    assert_eq!((outcomes[0].kind, outcomes[0].error_code), (enumerated("CPB_OBJECT_READING_REFUSED"), not_available));
    assert_eq!(outcomes[1].kind, enumerated("CPB_OBJECT_READING_OTHER_EXCHANGE"));
    let other: ProtocolsEventFields = empty();
    let mut step: ReadingStepFields = empty();
    // SAFETY: as above.
    check(unsafe { cpb_object_reading_take(reading.handle, &raw const other, &raw mut step) }, S::InvalidArgument);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own take many minutes under Miri, which runs one object in membership_tests.rs"
)]
fn a_range_beyond_the_object_is_answered_with_an_error() {
    let mut network = network();
    let content = content();
    let (begun, reading) = begin(&network, &hash_of(&content), LONG, None);
    ok(begun);
    // SAFETY: the handle is live and the bytes are those of the test.
    let stored = polled::<ReadingStepFields>(|step| unsafe {
        cpb_object_reading_take_stored(reading.handle, content.as_ptr(), content.len(), step)
    });
    assert_eq!(stored.unwrap().kind, enumerated("CPB_OBJECT_READING_PART"));
    ok(reading.ask(&network, 1));
    assert_eq!(give_range(&mut network, &content[1..]), (0, false));
    let step = reading.take(&network);
    let code = enumerated("CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE");
    assert_eq!((step.kind, u32::from(step.error_code)), (enumerated("CPB_OBJECT_READING_REFUSED"), code));
    // The end of the object is a range without bytes, and the whole is right.
    ok(reading.ask(&network, 1));
    assert_eq!(give_range(&mut network, &content), (0, true));
    assert_eq!(reading.take(&network).kind, enumerated("CPB_OBJECT_READING_WHOLE"));
}

#[test]
fn the_memory_of_an_object_is_checked() {
    let size = cpb_object_hasher_size();
    let mut memory = Memory::new(size + 16);
    let start = memory.start();
    let mut hasher = null_mut();
    let place = &raw mut hasher;
    let odd: *mut c_void = start.wrapping_byte_add(1);
    // SAFETY: the pointers are to values of the test or null.
    unsafe {
        check(cpb_object_hasher_init(place, null_mut(), size, SUITE), S::InvalidArgument);
        check(cpb_object_hasher_init(null_mut(), start, size, SUITE), S::InvalidArgument);
        check(cpb_object_hasher_init(place, odd, size, SUITE), S::MisalignedMemory);
        check(cpb_object_hasher_init(place, start, size - 1, SUITE), S::MemoryTooSmall);
        check(cpb_object_hasher_init(place, start, size, 0), S::InvalidArgument);
        check(cpb_object_hasher_init(place, start, size, u32::MAX), S::InvalidArgument);
        check(cpb_object_hasher_update(null_mut(), null(), 0), S::InvalidArgument);
        ok(cpb_object_hasher_init(place, start, size, SUITE));
        check(cpb_object_hasher_update(hasher, null(), 1), S::InvalidArgument);
        check(cpb_object_reading_wipe(hasher.cast()), S::InvalidArgument);
    }
    let built = cfg!(feature = "suite-0x0006");
    let other = u32::from(CipherSuite::Sm2Sm4GcmSm3.value());
    // SAFETY: as above.
    check(unsafe { cpb_object_hasher_init(place, start, size, other) }, if built { S::Ok } else { S::SuiteNotBuilt });
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own take many minutes under Miri, which runs one object in membership_tests.rs"
)]
fn a_reading_is_no_hash() {
    let (network, object) = (Network::new(), hash_of(b""));
    let reading = begin(&network, &object, 1, None).1;
    // SAFETY: the memory of the reading outlives the call.
    check(unsafe { cpb_object_hasher_update(reading.handle.cast(), null(), 0) }, S::InvalidArgument);
}

/// The application data `earlier` with another entry of `name`.
fn changed(earlier: &[u8], name: &core::ffi::CStr, value: Option<&[u8]>, salt: &[u8; 32]) -> Result<Vec<u8>, u32> {
    let mut buffer = vec![NOT_ZERO; DATA_CAPACITY];
    let mut length = 0;
    let value = value.map(lent);
    let value = value.as_ref().map_or(null(), |value: &LentBytes| &raw const *value);
    let (data, capacity) = (buffer.as_mut_ptr(), buffer.len());
    // SAFETY: the pointers are to values of this function.
    let status = unsafe {
        cpb_change_application_data(
            earlier.as_ptr(),
            earlier.len(),
            name.as_ptr(),
            value,
            salt.as_ptr(),
            data,
            capacity,
            &raw mut length,
        )
    };
    if status != S::Ok.value() {
        return Err(status);
    }
    buffer.truncate(length);
    Ok(buffer)
}

fn read(bytes: &[u8]) -> (u32, ApplicationDataFields) {
    let mut data = empty();
    // SAFETY: the pointers are to values of this function.
    let status = unsafe { cpb_read_application_data(bytes.as_ptr(), bytes.len(), &raw mut data) };
    (status, data)
}

#[test]
fn application_data_are_changed_and_read() {
    let first = changed(&[], CHAT_NAME, Some(b"en"), &SALT).unwrap();
    let both = changed(&first, LAMP_NAME, Some(&[]), &ANOTHER_SALT).unwrap();
    assert_eq!(changed(&first, CHAT_NAME, Some(b"en"), &ANOTHER_SALT), Err(S::Empty.value()));
    assert_eq!(changed(&first, LAMP_NAME, Some(b"1"), &SALT), Err(S::InvalidArgument.value()));
    assert_eq!(changed(&first, LAMP_NAME, Some(b"1"), &[0; 32]), Err(S::InvalidArgument.value()));
    assert_eq!(changed(&[], LAMP_NAME, Some(b"1"), &[0; 32]), Err(S::InvalidArgument.value()));
    assert_eq!(changed(&first[1..], LAMP_NAME, None, &SALT), Err(S::InvalidArgument.value()));
    assert_eq!(changed(&first, LAMP_NAME, Some(&[0; DATA_CAPACITY]), &ANOTHER_SALT), Err(S::BufferTooSmall.value()));
    let without = changed(&both, CHAT_NAME, None, &SALT).unwrap();
    let (status, data) = read(&without);
    ok(status);
    assert_eq!(data.entry_count, 1);

    let (status, data) = read(&both);
    ok(status);
    assert_eq!((data.salt, data.entry_count), (ANOTHER_SALT, 2));
    let data = &raw const data;
    for (position, name, value) in [(0, LAMP_NAME, b"".as_slice()), (1, CHAT_NAME, b"en")] {
        // SAFETY: the data are those of the test, and the structure is the one to fill.
        let by_position = polled(|entry| unsafe { cpb_get_application_data_entry(data, position, entry) });
        // SAFETY: as above.
        let by_name = polled(|entry| unsafe { cpb_find_application_data_entry(data, name.as_ptr(), entry) });
        for found in [by_position, by_name] {
            let found: ApplicationDataEntryFields = found.unwrap();
            assert_eq!((text_of(found.name).as_str(), bytes_of(found.value)), (name.to_str().unwrap(), value.to_vec()));
        }
    }
    let mut entry: ApplicationDataEntryFields = empty();
    // SAFETY: as above.
    unsafe {
        check(cpb_get_application_data_entry(data, 2, &raw mut entry), S::Empty);
        check(cpb_find_application_data_entry(data, c"com.example".as_ptr(), &raw mut entry), S::Empty);
    }
    check(read(&both[..both.len() - 1]).0, S::InvalidArgument);
    assert_eq!(defined("CPB_APPLICATION_DATA_SALT_LENGTH"), 32);
}

fn state_of(protocols: *mut ProtocolsHandle, core: *mut CoreHandle, held: &[u8]) -> (u32, u32) {
    let (mut state, mut data) = (0, empty::<ApplicationDataFields>());
    // SAFETY: the handles are live and the pointers are to values of this function.
    ok(unsafe {
        cpb_protocols_get_application_data_state(
            protocols,
            core,
            0,
            held.as_ptr(),
            held.len(),
            &raw mut state,
            &raw mut data,
        )
    });
    (state, data.entry_count)
}

#[test]
#[cfg_attr(
    miri,
    ignore = "devices of its own take many minutes under Miri, which runs one object in membership_tests.rs"
)]
fn the_application_data_of_a_group_are_asked_for() {
    let mut network = network();
    let (protocols, core, ..) = network.at(PHONE);
    let held = changed(&[], CHAT_NAME, Some(b"en"), &SALT).unwrap();
    for held in [held.as_slice(), &[]] {
        assert_eq!(state_of(protocols, core, held), (enumerated("CPB_APPLICATION_DATA_NOT_RECEIVED"), 0));
    }
    let mut memory = Memory::new(cpb_object_reading_size());
    let mut handle = null_mut();
    let size = cpb_object_reading_size();
    // SAFETY: the handles are live, and the memory has the size it needs.
    ok(unsafe { cpb_object_reading_init_application_data(&raw mut handle, memory.start(), size, protocols, core) });
    let reading = Reading { _memory: memory, handle };
    assert!(!reading.state().object_length_known);
    ok(reading.ask(&network, cpb_object_range_length(1)));
    network.run();
    let (_, asked) = request_at(&network, LAMP, "READ");
    assert_eq!(hash_bytes(&asked.object), hash_bytes(&reading.state().object));
}

#[test]
fn each_state_of_application_data_has_its_value() {
    let held = changed(&[], CHAT_NAME, Some(b"en"), &SALT).unwrap();
    let read = ApplicationData::read(&held).unwrap();
    for (state, name, entries) in [
        (ApplicationDataState::NoData, "NONE", 0),
        (ApplicationDataState::NotReceived, "NOT_RECEIVED", 0),
        (ApplicationDataState::Received(read), "RECEIVED", 1),
        (ApplicationDataState::Malformed, "MALFORMED", 0),
    ] {
        let (value, data) = told(state);
        assert_eq!(value, enumerated(&format!("CPB_APPLICATION_DATA_{name}")));
        assert_eq!(data.entries().count(), entries);
    }
}
