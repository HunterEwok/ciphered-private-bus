// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group copy that a group member takes between the parts of a `HostLine` longer than its memory, driven
//! through the exported functions alone, as a C program drives them: a group made by its owner on one
//! core, a second core bootstrapped into it, and a table of events filled by the data packets of a transfer.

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

use core::slice;

use cpb::codec::{
    CipherSuite, MESSAGE_HEADER_LENGTH, MessageKind, OWN_MAJOR_VERSION, OWN_MINOR_VERSION, REGISTERED_SUITES,
};
use cpb::crypto::suite_crypto;
use cpb::device::names::{RecordKind, Role, Rule};
use cpb::status::Status;

use crate::core_api::*;
use crate::device_tests::*;
use crate::made_group_tests::*;
use crate::manage_api::*;
use crate::manage_tests::life::sign;
use crate::session_api::{Transmit, cpb_core_poll_transmit};
use crate::transfer_api::{cpb_core_open_transfer, cpb_core_send_data, cpb_core_set_receive_limit};

/// The place of the group member beside its host, its line and its name.
const MEMBER: usize = OTHER;
const MEMBER_LINE: u16 = 1;
const MEMBER_NAME: &[u8] = b"kitchen lamp";
/// The first bytes of the candidates of the keys of the group owner: the confirming key of the first epoch, then the
/// recovery key of each epoch.
const OWNER_KEYS: [u8; 4] = [0x20, 0x28, 0x30, 0x38];
/// The key pairs of the group owner, each a private and a public key.
type Keys = [(Vec<u8>, Vec<u8>); OWNER_KEYS.len()];
/// The owner key updates the host makes in a row, and those each core keeps: one more, which a host leaves to
/// the device that takes its group copy.
const UPDATES: usize = 2;
const KEPT_UPDATES: u32 = 3;
/// The epochs of the group: the first, that of the group copy the member takes, and the one after it.
const FIRST_EPOCH: u16 = 0;
const NEXT_EPOCH: u16 = 1;
const THIRD_EPOCH: u16 = 2;
/// The application protocol and the length of the transfers.
const PROTOCOL: u16 = 9;
const TRANSFER_LENGTH: u32 = 4_096;
const PAYLOAD: &[u8] = b"payload of a transfer";
/// The packets of the transfer to the member: more than its table of events has places.
const PACKETS: u32 = 12;
/// The queued packets and the receive window of each core: the whole transfer.
const WINDOW: u32 = 16;
/// The room of each core for what the test drives.
const LIMITS: CoreLimits = CoreLimits {
    max_queued_packets: WINDOW,
    receive_window: WINDOW,
    kept_owner_key_updates: KEPT_UPDATES,
    max_hosted_epochs: KEPT_UPDATES,
    max_admission_requests: 1,
    max_bootstrapping_codes: 1,
    ..GROUP_LIMITS
};
/// The parts a group copy is given in.
const COPY_PART: usize = 1_000;
/// The length of the `HostLine`, past the memory of the core.
const LONG_LENGTH: usize = 4_000_000;
/// Where the length stands in the header of a message.
const LENGTH_PLACE: usize = 3;
/// Bytes of a cipher suite, and of the length of a list.
const CIPHER_SUITE_LENGTH: usize = 2;
const LIST_LENGTH: usize = 4;
/// Where the owner key updates of a group copy begin: after its header, cipher suite and their length.
const COPY_UPDATES: usize = MESSAGE_HEADER_LENGTH + CIPHER_SUITE_LENGTH + LIST_LENGTH;

/// Gives `to` everything `from` sends; what the last part of each message was answered.
fn carry(from: &Device, to: &Device) -> Vec<Status> {
    let mut answers = Vec::new();
    loop {
        // SAFETY: plain data, filled by the call.
        let mut sent: Transmit = unsafe { core::mem::zeroed() };
        sent.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
        // SAFETY: the core is live and the structure is the test's.
        let polled = status(unsafe { cpb_core_poll_transmit(from.core, &raw mut sent) });
        if polled == Status::Empty {
            return answers;
        }
        assert_eq!(polled, Status::Ok);
        // SAFETY: the core lends the part until the next call into it.
        let part = unsafe { slice::from_raw_parts(sent.part.bytes, sent.part.length) };
        let answer = receive(to, from, sent.message_length, sent.offset, part);
        let end = sent.offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap();
        if end == sent.message_length {
            answers.push(answer);
        }
    }
}

/// The host of a group of `suite` that its owner makes on it, and a device bootstrapped into it, a group member that
/// may send to the host.
fn host_and_member(suite: CipherSuite, keys: &Keys) -> [Device; 2] {
    let devices = [HOST, MEMBER].map(|line| device_with_key(suite, line, LIMITS));
    let [host, member] = &devices;
    make_group(suite, host, keys);
    begin_with_long_code(host, member, MEMBER_NAME);
    settle_whole(&devices);
    let code_number = code_number_of_request(host);
    // SAFETY: the core is live, here and below.
    ok(unsafe { cpb_core_draft_begin(host.core) });
    add_line(host, &code_number, MEMBER_NAME, MEMBER_LINE);
    // SAFETY: as above.
    ok(unsafe { cpb_core_draft_set_permissions(host.core, MEMBER_LINE, HOST_LINE, 1, true) });
    approve(host, keys);
    settle_whole(&devices);
    let state = state_of(member.core);
    assert_eq!((state.role, state.epoch, state.ready), (Role::Member.value(), FIRST_EPOCH, true));
    devices
}

/// The group copies that `host` writes with each owner key update the group owner makes on it.
fn copies_of_updates(host: &Device, keys: &Keys) -> [Vec<u8>; UPDATES] {
    let copies: Vec<_> = keys
        .windows(2)
        .skip(1)
        .map(|next| {
            let [(_, next), (_, after)] = next else { panic!() };
            // SAFETY: the core is live and the bytes are the test's.
            ok(unsafe {
                cpb_core_update_owner_key(host.core, TIME, next.as_ptr(), next.len(), after.as_ptr(), after.len())
            });
            store_all(host.core);
            sign(host.core, keys);
            let copy = written_records(host.core)
                .into_iter()
                .rfind(|(kind, _)| *kind == RecordKind::GroupCopy.value())
                .map(|(_, record)| record)
                .unwrap();
            poll_all(host.core);
            copy
        })
        .collect();
    assert_eq!(state_of(host.core).epoch, THIRD_EPOCH);
    copies.try_into().unwrap()
}

/// The message at the start of `bytes`.
fn first_message(bytes: &[u8]) -> &[u8] {
    let content = u32::from_be_bytes(*bytes[LENGTH_PLACE..].first_chunk().unwrap());
    &bytes[..MESSAGE_HEADER_LENGTH.checked_add(usize::try_from(content).unwrap()).unwrap()]
}

/// A transfer of `from` to `to`; its number, or the status that refuses it.
fn open_transfer(from: &Device, to: &Device) -> Result<u32, Status> {
    let mut number = 0;
    // SAFETY: the core is live and the pointers are to values of the test.
    let opened = status(unsafe {
        cpb_core_open_transfer(from.core, TIME, &raw const to.reference, TRANSFER_LENGTH, PROTOCOL, &raw mut number)
    });
    if opened == Status::Ok { Ok(number) } else { Err(opened) }
}

/// Fills the table of events of `member` with the data packets of a transfer of `host`.
fn fill_events(host: &Device, member: &Device) {
    // SAFETY: the core is live.
    ok(unsafe { cpb_core_set_receive_limit(member.core, PROTOCOL, PACKETS) });
    let transfer = open_transfer(host, member).unwrap();
    for packet in 1..=PACKETS {
        // SAFETY: the core is live and the pointers are to values of the test.
        ok(unsafe {
            cpb_core_send_data(
                host.core,
                TIME,
                &raw const member.reference,
                transfer,
                packet,
                false,
                PAYLOAD.as_ptr(),
                PAYLOAD.len(),
            )
        });
    }
    let answers = carry(host, member);
    assert_eq!((answers.first(), answers.last()), (Some(&Status::Ok), Some(&Status::Discarded)));
    assert_eq!(open_transfer(member, host), Err(Status::Capacity));
}

/// Gives `member` the group copy `copy`, which leads to the epoch whose recovery key is `next`.
fn give_copy(member: &Device, copy: &[u8], next: &[u8]) {
    let length = u64::try_from(copy.len()).unwrap();
    let mut offset = 0_u64;
    for part in copy.chunks(COPY_PART) {
        // SAFETY: the core is live and the bytes are the test's.
        ok(unsafe {
            cpb_core_take_group_copy(
                member.core,
                TIME,
                length,
                offset,
                part.as_ptr(),
                part.len(),
                next.as_ptr(),
                next.len(),
            )
        });
        offset = offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap();
    }
}

/// The start of a `HostLine` of [`LONG_LENGTH`] bytes that is owner key updates to its end, up to them.
fn start_of_long_message() -> Vec<u8> {
    let content = LONG_LENGTH.checked_sub(MESSAGE_HEADER_LENGTH).unwrap();
    let list = content.checked_sub(LIST_LENGTH).unwrap();
    let [content, list] = [content, list].map(|length| u32::try_from(length).unwrap().to_be_bytes());
    [&[OWN_MAJOR_VERSION, OWN_MINOR_VERSION, MessageKind::HostLine.value()][..], &content, &list].concat()
}

/// How the calls follow each other.
#[derive(Clone, Copy, Debug)]
struct Course {
    /// The records of the group copy are written before the next part of the message comes.
    written: bool,
    /// The first part of the message ends after the first owner key update, and not before it.
    with_first_update: bool,
}

/// A group member of `suite` receives the first part of a long message, takes a group copy that waits for
/// room among the events, receives the rest of the message, whose owner key update that follows leads past the
/// epoch of the copy, and is polled again.
fn take_copy_between_the_parts(suite: CipherSuite, course: Course) {
    let keys: Keys = owner_keys(suite, OWNER_KEYS);
    let [(_, _), (_, _), (_, next_of_copy), (_, _)] = &keys;
    let [host, member] = &host_and_member(suite, &keys);
    fill_events(host, member);
    let [to_next, to_third] = copies_of_updates(host, &keys);
    let updates = &to_third[COPY_UPDATES..];
    let first = first_message(updates);
    let second = first_message(&updates[first.len()..]);

    let mut message = start_of_long_message();
    if course.with_first_update {
        message.extend_from_slice(first);
    }
    let first_end = message.len();
    message.extend_from_slice(second);
    let second_end = message.len();
    message.resize(LONG_LENGTH, 0);
    let give = |start: usize, end: usize| {
        let [length, offset] = [LONG_LENGTH, start].map(|value| u64::try_from(value).unwrap());
        receive(member, host, length, offset, &message[start..end])
    };
    assert_eq!(give(0, first_end), Status::Ok);
    give_copy(member, &to_next, next_of_copy);
    if course.written {
        store_all(member.core);
    }
    // The move to the next epoch waits for room among the events.
    assert_eq!(state_of(member.core).epoch, FIRST_EPOCH);
    // Only the last part of a message tells whether it is discarded.
    assert_eq!(give(first_end, second_end), Status::Ok);
    let last = (give(second_end, LONG_LENGTH), last_check(member.core));
    // Polled again, the member moves to the epoch of the copy, and by the next update to the one after it.
    let mut epochs = poll_all(member.core);
    let update = receive(member, host, u64::try_from(second.len()).unwrap(), 0, second);
    epochs.extend(poll_all(member.core));
    assert_eq!(
        (last, update, &epochs[..]),
        ((Status::Discarded, Rule::Capacity), Status::Ok, &[NEXT_EPOCH, THIRD_EPOCH][..]),
        "{suite:?}, {course:?}"
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "two cores and the group owner sign and check signatures in every suite; the other tests here call \
              every one of these functions under Miri"
)]
fn a_member_that_takes_a_copy_between_the_parts_of_a_long_message_moves_to_its_epoch_in_every_suite() {
    let suites = REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some());
    suites.for_each(|suite| {
        take_copy_between_the_parts(suite, Course { written: true, with_first_update: true });
    });
}

#[test]
#[cfg(feature = "suite-0x0001")]
#[cfg_attr(miri, ignore = "two cores and the group owner sign and check signatures, as in the test above")]
fn a_copy_taken_before_the_updates_of_a_long_message_or_not_yet_written_moves_the_member_too() {
    for (written, with_first_update) in [(true, false), (false, true), (false, false)] {
        take_copy_between_the_parts(SUITE, Course { written, with_first_update });
    }
}
