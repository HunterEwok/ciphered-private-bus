// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group that its owner makes on the first of two cores, and what the tests carry between the cores, all
//! through the exported functions alone, as a C program drives them.

#![cfg(all(
    feature = "key-in-library",
    feature = "host",
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005",
        feature = "suite-0x0006"
    )
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ptr::null;
use core::slice;

use cpb::codec::CipherSuite;
use cpb::crypto::suite_crypto;
use cpb::device::events::EVENT_KIND_EPOCH_CHANGED;
use cpb::device::names::Rule;
use cpb::status::Status;

use crate::bootstrap_api::{cpb_core_issue_bootstrapping_code, cpb_core_start_bootstrapping};
use crate::core_api::*;
use crate::device_tests::*;
use crate::manage_api::*;
use crate::manage_tests::life::{approve_draft, owner_key, sign, sign_approval};
use crate::peer_api::cpb_core_receive;
use crate::session_api::{Transmit, cpb_core_poll_transmit};

/// The two devices, by their place.
pub(crate) const HOST: usize = 0;
pub(crate) const OTHER: usize = 1;
/// The line of the host in the group.
pub(crate) const HOST_LINE: u16 = 0;
const HOST_NAME: &[u8] = b"host";
const GROUP_NAME: &[u8] = b"home";
/// The session lifetime of the group, in seconds.
const LIFETIME: u32 = 600;
/// The time of the calls, in milliseconds.
pub(crate) const TIME: u64 = 1_000;
/// How long a bootstrapping code stays open, in seconds, and more bytes than it has.
pub(crate) const VALID_SECONDS: u32 = 60;
const CODE_ROOM: usize = 16_384;
/// The most rounds in which two devices with nothing to wait for take what they have for each other.
const ROUNDS: usize = 4;

/// Checks that a call answered `CPB_STATUS_OK`.
#[track_caller]
pub(crate) fn ok(value: u32) {
    assert_eq!(status(value), Status::Ok);
}

/// Polls the events of `core` and writes its records until neither waits; the epochs it reports.
pub(crate) fn poll_all(core: *mut CoreHandle) -> Vec<u16> {
    let mut epochs = Vec::new();
    loop {
        store_all(core);
        // SAFETY: plain data, filled by the call.
        let mut event: EventFields = unsafe { core::mem::zeroed() };
        event.struct_size = u32::try_from(size_of::<EventFields>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_event(core, &raw mut event) });
        if polled == Status::Empty {
            return epochs;
        }
        assert_eq!(polled, Status::Ok);
        if event.kind == EVENT_KIND_EPOCH_CHANGED {
            epochs.push(state_of(core).epoch);
        }
    }
}

/// Carries what the devices have for each other and polls everything of both.
pub(crate) fn settle_whole(devices: &[Device]) {
    for _ in 0..ROUNDS {
        settle(devices, TIME);
        for device in devices {
            poll_all(device.core);
        }
    }
}

/// The check `core` named last.
pub(crate) fn last_check(core: *mut CoreHandle) -> Rule {
    // SAFETY: plain data, filled by the call.
    let mut record: LogRecordFields = unsafe { core::mem::zeroed() };
    record.struct_size = u32::try_from(size_of::<LogRecordFields>()).unwrap();
    // SAFETY: the core is live and the structure is the test's.
    ok(unsafe { cpb_core_last_error(core, &raw mut record) });
    Rule::from_value(record.check).unwrap()
}

/// Gives `to` the bytes `part` at `offset` of a message of `length` bytes from `from`.
pub(crate) fn receive(to: &Device, from: &Device, length: u64, offset: u64, part: &[u8]) -> Status {
    // SAFETY: the core is live and the bytes are the test's or lent by another core.
    status(unsafe {
        cpb_core_receive(to.core, TIME, &raw const from.address, length, offset, part.as_ptr(), part.len())
    })
}

/// The messages `device` sends now, each with the transport address of a reply.
pub(crate) fn sent_by(device: &Device) -> Vec<(u8, Vec<u8>)> {
    let mut messages: Vec<(u8, Vec<u8>)> = Vec::new();
    loop {
        // SAFETY: plain data, filled by the call.
        let mut sent: Transmit = unsafe { core::mem::zeroed() };
        sent.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_transmit(device.core, &raw mut sent) });
        if polled == Status::Empty {
            return messages;
        }
        assert_eq!(polled, Status::Ok);
        // SAFETY: the core lends the part until the next call into it.
        let part = unsafe { slice::from_raw_parts(sent.part.bytes, sent.part.length) };
        if sent.offset == 0 {
            messages.push((sent.destination.transport_address.bytes[0], Vec::new()));
        }
        messages.last_mut().unwrap().1.extend_from_slice(part);
    }
}

/// The code number of the first admission request `host` holds.
pub(crate) fn code_number_of_request(host: &Device) -> Vec<u8> {
    // SAFETY: plain data, filled by the call.
    let mut request: AdmissionRequestFields = unsafe { core::mem::zeroed() };
    request.struct_size = u32::try_from(size_of::<AdmissionRequestFields>()).unwrap();
    // SAFETY: the core is live and the structure is the test's.
    ok(unsafe { cpb_core_get_admission_request(host.core, 0, &raw mut request) });
    // SAFETY: the core lends the bytes until the next call into it.
    unsafe { slice::from_raw_parts(request.code_number.bytes, request.code_number.length) }.to_vec()
}

/// The key pairs of the group owner in `suite`, each a private and a public key, from candidates that begin with the
/// bytes `firsts`.
pub(crate) fn owner_keys<const KEYS: usize>(suite: CipherSuite, firsts: [u8; KEYS]) -> [(Vec<u8>, Vec<u8>); KEYS] {
    let crypto = suite_crypto(suite).unwrap();
    firsts.map(|first| owner_key(crypto, first))
}

/// Adds the line of the device that `code_number` names, or of the host itself, to the draft of `host`.
pub(crate) fn add_line(host: &Device, code_number: &[u8], name: &[u8], line: u16) {
    let mut index = u16::MAX;
    let number = if code_number.is_empty() { null() } else { code_number.as_ptr() };
    // SAFETY: the core is live and the pointers are null or to values of the test.
    ok(unsafe {
        cpb_core_draft_add_member(host.core, number, code_number.len(), name.as_ptr(), name.len(), &raw mut index)
    });
    assert_eq!(index, line);
}

/// The group owner approves the draft of `host`, and its records are written.
pub(crate) fn approve(host: &Device, keys: &[(Vec<u8>, Vec<u8>)]) {
    approve_draft(host.core, TIME);
    // The random seed of the salts is written before the group owner is asked to sign.
    store_all(host.core);
    sign_approval(host.core, keys);
    store_all(host.core);
}

/// Makes `host` the host of a group of `suite` that its owner makes on it: the first of `keys` is the confirming key
/// of the first epoch, the second its recovery key.
pub(crate) fn make_group(suite: CipherSuite, host: &Device, keys: &[(Vec<u8>, Vec<u8>)]) {
    let [(_, confirming), (_, next), ..] = keys else { panic!("a group needs a confirming key and a recovery key") };
    let suite = u32::from(suite.value());
    // SAFETY: the core is live and the bytes are the test's, here and below.
    ok(unsafe {
        cpb_core_create_group(host.core, suite, confirming.as_ptr(), confirming.len(), next.as_ptr(), next.len())
    });
    assert_eq!(sign(host.core, keys).len(), 1);
    store_all(host.core);
    // SAFETY: as above.
    ok(unsafe { cpb_core_draft_begin(host.core) });
    add_line(host, &[], HOST_NAME, HOST_LINE);
    // SAFETY: as above.
    unsafe {
        ok(cpb_core_draft_set_session_lifetime(host.core, LIFETIME));
        ok(cpb_core_draft_set_group_name(host.core, GROUP_NAME.as_ptr(), GROUP_NAME.len()));
    }
    approve(host, keys);
}

/// Begins the bootstrapping of `new` with a code of `host`; `name` is the name it proposes.
pub(crate) fn begin_with_long_code(host: &Device, new: &Device, name: &[u8]) {
    let (mut code, mut length, mut code_id) = (vec![0; CODE_ROOM], 0, 0);
    // SAFETY: the core is live and the pointers are null or to values of the test.
    ok(unsafe {
        cpb_core_issue_bootstrapping_code(
            host.core,
            TIME,
            VALID_SECONDS,
            null(),
            code.as_mut_ptr(),
            code.len(),
            &raw mut length,
            &raw mut code_id,
        )
    });
    // SAFETY: the core is live and the bytes are the test's.
    ok(unsafe { cpb_core_start_bootstrapping(new.core, TIME, code.as_ptr(), length, name.as_ptr(), name.len()) });
}
