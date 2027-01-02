// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The tests of bootstrapping in a build with the host part.

use cpb::device::bootstrap_codes::{CodeCloseReason, MAX_CODE_NOTE_LENGTH};
use cpb::device::events::{
    EVENT_KIND_ADMISSION_REQUEST_HELD, EVENT_KIND_BOOTSTRAPPED, EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED,
};
use cpb::device::log::MAX_HASH_LENGTH;
use cpb::device::names::Role;

use super::*;
use crate::core_api::{
    CoreLimits, EventFields, KeyReferenceFields, LentBytes, cpb_core_get_device_key, cpb_core_last_error,
    cpb_core_poll_event,
};
use crate::device_tests::{Device, GROUP_LIMITS, SUITE, device_outside, same_device, settle, state_of, store_all};
use crate::group_tests::{HOST, LATER_TIME, device_of_group};
use crate::manage_api::{AdmissionRequestFields, cpb_core_draft_add_member, cpb_core_draft_begin};

/// More bytes than a bootstrapping code has.
const ROOM: usize = 1_024;
/// A length no call writes.
const UNWRITTEN: usize = usize::MAX;
/// The name the new device proposes.
const NAME: &[u8] = b"kitchen lamp";
/// The note the application of the host keeps with its code.
const NOTE: &[u8] = b"brought by the phone";
/// One code and one admission request.
const ONE_AT_A_TIME: CoreLimits = CoreLimits { max_admission_requests: 1, max_bootstrapping_codes: 1, ..GROUP_LIMITS };
/// The same, with room for the line of one more device in a draft.
const ONE_LINE_MORE: CoreLimits =
    CoreLimits { max_hosted_members: GROUP_LIMITS.max_hosted_members + 1, ..ONE_AT_A_TIME };
/// The time by which a code issued at [`TIME`] is closed.
const PAST_THE_CODE: u64 = TIME + 60_000;

/// An admission request to be filled.
fn empty_request() -> AdmissionRequestFields {
    // SAFETY: plain data, whose size is set as the caller sets it.
    let mut request: AdmissionRequestFields = unsafe { core::mem::zeroed() };
    request.struct_size = u32::try_from(size_of::<AdmissionRequestFields>()).unwrap();
    request
}

/// What the call that issues a code gave.
#[derive(Debug)]
struct Issued {
    status: Status,
    length: usize,
    code_id: u32,
    buffer: Vec<u8>,
}

impl Issued {
    fn code(&self) -> &[u8] {
        &self.buffer[..self.length]
    }
}

/// Issues a code for `new_device` into a buffer of `capacity` bytes.
fn issue(host: &Device, valid_seconds: u32, new_device: *const KeyReferenceFields, capacity: usize) -> Issued {
    let (mut buffer, mut length, mut code_id) = (vec![0; capacity], UNWRITTEN, NO_CODE);
    // SAFETY: the core is live, `new_device` is null or of the test, and the rest is of the test.
    let status = status(unsafe {
        cpb_core_issue_bootstrapping_code(
            host.core,
            TIME,
            valid_seconds,
            new_device,
            buffer.as_mut_ptr(),
            capacity,
            &raw mut length,
            &raw mut code_id,
        )
    });
    Issued { status, length, code_id, buffer }
}

/// The own code of `device`, written into a buffer of `capacity` bytes.
fn issue_own(device: &Device, capacity: usize) -> Issued {
    let (mut buffer, mut length) = (vec![0; capacity], UNWRITTEN);
    // SAFETY: the core is live and the pointers are to values of the test.
    let status = status(unsafe {
        cpb_core_issue_device_bootstrapping_code(device.core, buffer.as_mut_ptr(), capacity, &raw mut length)
    });
    Issued { status, length, code_id: NO_CODE, buffer }
}

/// Begins the bootstrapping of `device` with `code` and `name`.
fn start(device: &Device, code: &[u8], name: &[u8]) -> Status {
    // SAFETY: the core is live and the bytes are the test's.
    status(unsafe {
        cpb_core_start_bootstrapping(device.core, TIME, code.as_ptr(), code.len(), name.as_ptr(), name.len())
    })
}

/// Bytes lent by the last call, copied.
fn copied(lent: LentBytes) -> Vec<u8> {
    if lent.bytes.is_null() {
        assert_eq!(lent.length, 0);
        return Vec::new();
    }
    // SAFETY: lent by the last call on the core, and no other call was made since.
    unsafe { core::slice::from_raw_parts(lent.bytes, lent.length) }.to_vec()
}

/// An event of bootstrapping, copied.
#[derive(Debug)]
struct Seen {
    kind: u32,
    device: KeyReferenceFields,
    code_number: Vec<u8>,
    name: Vec<u8>,
    code_id: u32,
    close_reason: u32,
}

/// The events of bootstrapping `device` has waiting; the others are polled too.
fn events(device: &Device) -> Vec<Seen> {
    let kinds = [EVENT_KIND_BOOTSTRAPPED, EVENT_KIND_ADMISSION_REQUEST_HELD, EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED];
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
            let detail = unsafe { event.detail.bootstrapping };
            seen.push(Seen {
                kind: event.kind,
                device: detail.device,
                code_number: copied(detail.code_number),
                name: copied(detail.proposed_display_name),
                code_id: detail.code_id,
                close_reason: detail.close_reason,
            });
        }
    }
}

/// The status that refuses the admission request at `position`.
fn no_request_at(host: &Device, position: u32) -> Option<Status> {
    request_at(host, position).err()
}

/// The admission request at `position`: its device, its key, the name, the code number and the note.
fn request_at(host: &Device, position: u32) -> Result<(KeyReferenceFields, [Vec<u8>; 4]), Status> {
    let mut request = empty_request();
    // SAFETY: the core is live and the structure is the test's.
    let given = status(unsafe { cpb_core_get_admission_request(host.core, position, &raw mut request) });
    if given == Status::Ok {
        let lent = [request.device_key, request.proposed_display_name, request.code_number, request.code_note];
        Ok((request.device, lent.map(copied)))
    } else {
        Err(given)
    }
}

/// Keeps `note` with the code `code_id`.
fn set_note(host: &Device, code_id: u32, note: &[u8]) -> Status {
    // SAFETY: the core is live and the bytes are the test's.
    status(unsafe { cpb_core_set_code_note(host.core, code_id, note.as_ptr(), note.len()) })
}

/// Drops the admission request of `code_number`.
fn drop_request(host: &Device, code_number: &[u8]) -> Status {
    // SAFETY: the core is live and the bytes are the test's.
    status(unsafe { cpb_core_drop_admission_request(host.core, code_number.as_ptr(), code_number.len()) })
}

/// The public key of `device`.
fn public_key(device: &Device) -> Vec<u8> {
    let (mut key, mut length) = (vec![0; SUITE.lengths().device_key], 0);
    // SAFETY: the core is live and the pointers are to values of the test.
    let given = unsafe { cpb_core_get_device_key(device.core, key.as_mut_ptr(), key.len(), &raw mut length) };
    assert_eq!((status(given), length), (Status::Ok, key.len()));
    key
}

/// A host of a group and a device outside it.
fn pair() -> [Device; 2] {
    [device_of_group(HOST, ONE_AT_A_TIME), device_outside(ONE_AT_A_TIME)]
}

#[test]
#[cfg_attr(
    miri,
    ignore = "two cores sign and check P-256 signatures twice over, about an hour under Miri; the other tests \
              here call each function under Miri"
)]
fn a_new_device_is_bootstrapped_through_the_interface_with_a_code_of_either_side() {
    for of_host in [true, false] {
        let devices = pair();
        let [host, new] = &devices;
        let (code, code_id) = if of_host {
            let issued = issue(host, VALID_SECONDS, &raw const new.reference, ROOM);
            assert_eq!(issued.status, Status::Ok);
            (issued.code().to_vec(), issued.code_id)
        } else {
            let issued = issue_own(new, ROOM);
            assert_eq!(issued.status, Status::Ok);
            let (code, mut code_id) = (issued.code().to_vec(), NO_CODE);
            // SAFETY: the core is live and the pointers are to values of the test.
            let taken = unsafe {
                cpb_core_accept_bootstrapping_code(
                    host.core,
                    TIME,
                    VALID_SECONDS,
                    code.as_ptr(),
                    code.len(),
                    &raw mut code_id,
                )
            };
            assert_eq!(status(taken), Status::Ok);
            (code, code_id)
        };
        assert_ne!(code_id, NO_CODE);
        let note: &[u8] = if of_host { NOTE } else { &[] };
        assert_eq!(set_note(host, NO_CODE, note), Status::InvalidArgument);
        assert_eq!(set_note(host, code_id, &[0; MAX_CODE_NOTE_LENGTH + 1]), Status::InvalidArgument);
        assert_eq!(set_note(host, code_id, note), Status::Ok);
        assert_eq!(start(new, &code, NAME), Status::Ok);
        store_all(new.core);
        settle(&devices, TIME);
        let state = state_of(new.core);
        assert_eq!((state.role, state.epoch), (Role::NewDevice.value(), state_of(host.core).epoch));
        // The new device names the host, and the host the new device.
        let bootstrapped = events(new);
        assert_eq!(bootstrapped.iter().map(|event| event.kind).collect::<Vec<_>>(), [EVENT_KIND_BOOTSTRAPPED]);
        assert!(same_device(&bootstrapped[0].device, &host.reference));
        let at_host = events(host);
        let kinds: Vec<u32> = at_host.iter().map(|event| event.kind).collect();
        assert_eq!(kinds, [EVENT_KIND_ADMISSION_REQUEST_HELD, EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED]);
        let [held, closed] = &at_host[..] else { panic!() };
        assert!(same_device(&held.device, &new.reference));
        assert_eq!((&held.name[..], &held.code_number), (NAME, &bootstrapped[0].code_number));
        assert_eq!((closed.code_id, closed.close_reason), (code_id, CodeCloseReason::Used.value()));
        // The request, as the group owner sees it, until it is refused.
        let (device, [key, name, number, kept]) = request_at(host, 0).unwrap();
        assert!(same_device(&device, &new.reference));
        assert_eq!((key, &name[..], &number), (public_key(new), NAME, &held.code_number));
        assert_eq!((kept, number.len()), (note.to_vec(), SUITE.lengths().hash));
        assert_eq!(set_note(host, code_id, note), Status::InvalidArgument);
        assert_eq!(no_request_at(host, 1), Some(Status::Empty));
        assert_eq!(drop_request(host, &number[1..]), Status::InvalidArgument);
        assert_eq!(drop_request(host, &number), Status::Ok);
        assert_eq!(no_request_at(host, 0), Some(Status::Empty));
        assert_eq!(drop_request(host, &number), Status::InvalidArgument);
    }
}

/// The core lends the code number and the name of a request from its own memory, so the application
/// copies them before it gives them back.
#[test]
#[cfg_attr(miri, ignore = "two cores sign and check signatures")]
fn what_the_core_lends_of_a_request_is_copied_before_it_is_given_back() {
    let devices = [device_of_group(HOST, ONE_LINE_MORE), device_outside(ONE_AT_A_TIME)];
    let [host, new] = &devices;
    let issued = issue(host, VALID_SECONDS, &raw const new.reference, ROOM);
    assert_eq!((issued.status, start(new, issued.code(), NAME)), (Status::Ok, Status::Ok));
    store_all(new.core);
    settle(&devices, TIME);
    let mut request = empty_request();
    // SAFETY: the core is live and the structure is the test's, here and below.
    assert_eq!(status(unsafe { cpb_core_get_admission_request(host.core, 0, &raw mut request) }), Status::Ok);
    // SAFETY: as above.
    assert_eq!(status(unsafe { cpb_core_draft_begin(host.core) }), Status::Ok);
    // SAFETY: as above.
    assert_eq!(status(unsafe { cpb_core_get_admission_request(host.core, 0, &raw mut request) }), Status::Ok);
    let (number, name) = (request.code_number, request.proposed_display_name);
    let (own_number, own_name) = (copied(number), copied(name));
    let own = |bytes: &[u8]| LentBytes { bytes: bytes.as_ptr(), length: bytes.len() };
    let mut line = u16::MAX;
    let mut add = |number: LentBytes, name: LentBytes| {
        // SAFETY: the core is live, and the bytes are the test's or lent by the core.
        status(unsafe {
            cpb_core_draft_add_member(host.core, number.bytes, number.length, name.bytes, name.length, &raw mut line)
        })
    };
    assert_eq!(add(number, own(&own_name)), Status::InvalidArgument);
    assert_eq!(add(own(&own_number), name), Status::InvalidArgument);
    assert_eq!(add(own(&own_number), own(&own_name)), Status::Ok);
    // SAFETY: as above.
    let dropped = unsafe { cpb_core_drop_admission_request(host.core, number.bytes, number.length) };
    assert_eq!(status(dropped), Status::InvalidArgument);
    assert_eq!(drop_request(host, &own_number), Status::Ok);
}

#[test]
fn a_buffer_too_small_for_a_code_gives_the_length_it_needs() {
    let [host, new] = pair();
    let named = &raw const new.reference;
    for new_device in [null(), named] {
        let small = issue(&host, VALID_SECONDS, new_device, 0);
        assert_eq!((small.status, small.code_id), (Status::BufferTooSmall, NO_CODE));
        let short = issue(&host, VALID_SECONDS, new_device, small.length - 1);
        assert_eq!((short.status, short.length), (Status::BufferTooSmall, small.length));
        assert!(short.buffer.iter().all(|byte| *byte == 0));
        // No code was opened by either: the one place is free.
        let whole = issue(&host, VALID_SECONDS, new_device, small.length);
        assert_eq!((whole.status, whole.length), (Status::Ok, small.length));
        // SAFETY: the core is live.
        let revoked = unsafe { cpb_core_revoke_bootstrapping_code(host.core, TIME, whole.code_id) };
        assert_eq!(status(revoked), Status::Ok);
        let closed = events(&host);
        assert_eq!(closed.len(), 1);
        assert_eq!((closed[0].code_id, closed[0].close_reason), (whole.code_id, CodeCloseReason::Revoked.value()));
    }
    let small = issue_own(&new, 0);
    assert_eq!(small.status, Status::BufferTooSmall);
    assert_eq!(issue_own(&new, small.length - 1).status, Status::BufferTooSmall);
    assert_eq!(issue_own(&new, small.length).status, Status::Ok);
}

#[test]
fn a_code_past_its_time_is_reported_closed() {
    let devices = pair();
    let code = issue(&devices[0], VALID_SECONDS, null(), ROOM);
    // SAFETY: the core is live.
    let ticked = unsafe { crate::session_api::cpb_core_handle_timeout(devices[0].core, PAST_THE_CODE) };
    assert_eq!(status(ticked), Status::Ok);
    let closed = events(&devices[0]);
    assert_eq!(closed.len(), 1);
    assert_eq!((closed[0].code_id, closed[0].close_reason), (code.code_id, CodeCloseReason::TimePassed.value()));
}

#[test]
fn arguments_that_are_none_are_refused_and_said_so() {
    let [host, new] = pair();
    let (mut length, mut buffer) = (UNWRITTEN, vec![0_u8; ROOM]);
    let too_long = KeyReferenceFields { length: u8::MAX, bytes: [0; MAX_HASH_LENGTH] };
    let no_reference = KeyReferenceFields { length: 0, bytes: [0; MAX_HASH_LENGTH] };
    for new_device in [&raw const too_long, &raw const no_reference] {
        assert_eq!(issue(&host, VALID_SECONDS, new_device, ROOM).status, Status::InvalidArgument);
    }
    assert_eq!(issue(&host, 0, null(), ROOM).status, Status::InvalidArgument);
    let mut numbers = [0_u32; 2];
    // SAFETY: the core is live, and each call gives one null or misaligned pointer, which is not used.
    let answers = unsafe {
        let misaligned = numbers.as_mut_ptr().wrapping_byte_add(1);
        let code = buffer.as_mut_ptr();
        [
            cpb_core_issue_bootstrapping_code(
                host.core,
                TIME,
                VALID_SECONDS,
                null(),
                code,
                ROOM,
                null_mut(),
                null_mut(),
            ),
            cpb_core_issue_bootstrapping_code(
                host.core,
                TIME,
                VALID_SECONDS,
                null(),
                null_mut(),
                ROOM,
                &raw mut length,
                null_mut(),
            ),
            cpb_core_issue_bootstrapping_code(
                host.core,
                TIME,
                VALID_SECONDS,
                null(),
                code,
                ROOM,
                &raw mut length,
                misaligned,
            ),
            cpb_core_accept_bootstrapping_code(host.core, TIME, VALID_SECONDS, null(), ROOM, null_mut()),
            cpb_core_accept_bootstrapping_code(host.core, TIME, VALID_SECONDS, code, ROOM, misaligned),
            cpb_core_accept_bootstrapping_code(host.core, TIME, VALID_SECONDS, code, ROOM, null_mut()),
            cpb_core_revoke_bootstrapping_code(host.core, TIME, NO_CODE),
            cpb_core_get_admission_request(host.core, 0, null_mut()),
            cpb_core_drop_admission_request(host.core, null(), ROOM),
            cpb_core_issue_device_bootstrapping_code(new.core, code, ROOM, null_mut()),
            cpb_core_issue_device_bootstrapping_code(new.core, null_mut(), ROOM, &raw mut length),
            cpb_core_start_bootstrapping(new.core, TIME, null(), ROOM, NAME.as_ptr(), NAME.len()),
            cpb_core_start_bootstrapping(new.core, TIME, code, ROOM, null(), ROOM),
        ]
    };
    assert_eq!(answers.map(status), [Status::InvalidArgument; 13]);
    assert_eq!(length, UNWRITTEN);
    // SAFETY: plain data, filled by the call.
    let mut record: crate::core_api::LogRecordFields = unsafe { core::mem::zeroed() };
    record.struct_size = u32::try_from(size_of_val(&record)).unwrap();
    // SAFETY: the core is live and the structure is the test's.
    assert_eq!(status(unsafe { cpb_core_last_error(new.core, &raw mut record) }), Status::Ok);
    assert_eq!((status(record.status), record.time), (Status::InvalidArgument, TIME));
    let mut small = empty_request();
    small.struct_size -= 1;
    // SAFETY: the core is live and the structure is the test's.
    let refused = unsafe { cpb_core_get_admission_request(host.core, 0, &raw mut small) };
    assert_eq!(status(refused), Status::InvalidArgument);
}

#[test]
fn a_core_of_another_role_refuses_the_functions() {
    let [host, new] = pair();
    let code = issue(&host, VALID_SECONDS, null(), ROOM);
    // The host is no new device.
    assert_eq!(start(&host, code.code(), NAME), Status::WrongState);
    let refused = issue_own(&host, ROOM);
    assert_eq!((refused.status, refused.length), (Status::WrongState, UNWRITTEN));
    // The new device, in a session, is no host.
    assert_eq!(start(&new, code.code(), NAME), Status::Ok);
    store_all(new.core);
    let refused = issue(&new, VALID_SECONDS, null(), ROOM);
    assert_eq!((refused.status, refused.length), (Status::NotHost, UNWRITTEN));
    assert_eq!(no_request_at(&new, 0), Some(Status::NotHost));
    assert_eq!(drop_request(&new, NAME), Status::NotHost);
    // SAFETY: the core is live and the bytes are the test's.
    let refused = unsafe {
        [
            cpb_core_accept_bootstrapping_code(
                new.core,
                LATER_TIME,
                VALID_SECONDS,
                code.buffer.as_ptr(),
                code.length,
                null_mut(),
            ),
            cpb_core_revoke_bootstrapping_code(new.core, LATER_TIME, code.code_id),
        ]
    };
    assert_eq!(refused.map(status), [Status::NotHost; 2]);
}
