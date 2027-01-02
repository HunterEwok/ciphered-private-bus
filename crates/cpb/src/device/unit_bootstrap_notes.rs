// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The note the application of a host keeps with a bootstrapping code: it is in the record of the admission
//! request made with the code, and comes back with it after a restart (format 8.5; `api.md` 7.2, 8.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::{CodeCloseReason, MAX_CODE_NOTE_LENGTH};
use super::bootstrap_requests::ADMISSION_REQUEST_FORM;
use super::names::{RecordKind, StoreOperation};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, PIPE_FILL_BYTE, collect, memories};
use super::unit_session_support::START;
use super::unit_support::{Memory, poll_record};
use crate::codec::{MessageKind, Number};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The note of a test.
const NOTE: &[u8] = b"brought by the phone in the hall";
/// Another one.
const OTHER_NOTE: &[u8] = b"typed here";
/// The bytes of the longest note.
const NOTE_BYTE: u8 = 0x7E;
/// The number of the group state of the host.
const GROUP_STATE: Number = Number::FIRST;
/// Where a record holds its form.
const FORM_PLACE: core::ops::Range<usize> = 2..4;
/// The form of the record of an admission request without a note.
const FORM_WITHOUT_NOTE: u16 = 1;
/// Bytes of the length of the note in the record.
const NOTE_LENGTH_FIELD: usize = 1;

/// Opens a code of the host on both devices of `nodes`; its number on the host.
fn open_issued(nodes: &mut [Node<'_>], _: &mut [Disk]) -> u32 {
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    code_id
}

/// As [`open_issued`], with a code of the new device that the host takes.
fn open_accepted(nodes: &mut [Node<'_>], _: &mut [Disk]) -> u32 {
    let code = issue_own(&mut nodes[NEW]);
    start(&mut nodes[NEW], &code);
    nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &code).unwrap()
}

/// Writes the records of `nodes` to `disks` and passes their messages until the host has written the record of an
/// admission request, and nothing after it; the bytes of that record.
fn until_request_written(nodes: &mut [Node<'_>], disks: &mut [Disk]) -> Vec<u8> {
    for _ in 0..MOST_ROUNDS {
        for (position, (node, disk)) in nodes.iter_mut().zip(disks.iter_mut()).enumerate() {
            while let Some(polled) = poll_record(&mut node.core) {
                node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
                let is_request = polled.kind == RecordKind::AdmissionRequest;
                let bytes = polled.bytes.clone();
                assert!(!is_request || (position, polled.operation) == (HOST, StoreOperation::Write));
                disk.apply(polled);
                if is_request {
                    return bytes;
                }
            }
        }
        let messages = collect(nodes);
        for node in nodes.iter_mut() {
            node.take_events();
        }
        assert_eq!(deliver_all(nodes, &messages), []);
    }
    panic!("no admission request");
}

/// The note of the first admission request of `node`.
fn note_of(node: &Node<'_>) -> Vec<u8> {
    node.core.admission_request(0).unwrap().code_note.to_vec()
}

/// Bootstraps a new device with the code that `open` opens and the note `note`, cuts the power of the host once the
/// record of the admission request is written, and compares the note after the start with the one given.
fn note_survives(open: fn(&mut [Node<'_>], &mut [Disk]) -> u32, note: &[u8]) {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, GROUP_STATE);
    let code_id = open(&mut nodes, &mut disks);
    assert_eq!(nodes[HOST].core.set_code_note(code_id, note), Ok(()));
    until_request_written(&mut nodes, &mut disks);
    assert_eq!(note_of(&nodes[HOST]), note);

    let mut memory = Memory::new(&bootstrap_config(), PIPE_FILL_BYTE);
    let mut host = disks[HOST].restart(&mut memory, &nodes[HOST]);
    start_on(&mut host, &mut disks[HOST]).unwrap();
    assert_eq!(note_of(&host), note);
    let request = host.core.admission_request(0).unwrap();
    assert_eq!((request.device, request.proposed_display_name), (nodes[NEW].device(), PROPOSED_NAME));
}

#[test]
fn the_note_of_a_code_the_host_issued_is_in_the_record_of_the_request() {
    for note in [NOTE, &[NOTE_BYTE; MAX_CODE_NOTE_LENGTH], &[]] {
        note_survives(open_issued, note);
    }
}

#[test]
fn the_note_of_a_code_the_new_device_issued_is_in_the_record_of_the_request() {
    note_survives(open_accepted, NOTE);
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
#[test]
fn the_note_of_a_short_code_is_in_the_record_of_the_request() {
    use super::unit_short_code_support::{issue_short, open_window, type_code};

    note_survives(
        |nodes, disks| {
            let digits = issue_short(&mut nodes[NEW], &mut disks[NEW]);
            open_window(&mut nodes[NEW]);
            type_code(&mut nodes[HOST], &digits)
        },
        NOTE,
    );
}

#[test]
fn a_request_whose_record_has_no_place_for_a_note_is_given_with_an_empty_one() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, GROUP_STATE);
    open_issued(&mut nodes, &mut disks);
    let written = until_request_written(&mut nodes, &mut disks);
    assert_eq!(written[FORM_PLACE], ADMISSION_REQUEST_FORM.to_be_bytes());

    // The record as an earlier library wrote it.
    let record = disks[HOST].bytes_mut(RecordKind::AdmissionRequest);
    record.truncate(written.len().checked_sub(NOTE_LENGTH_FIELD).unwrap());
    record[FORM_PLACE].copy_from_slice(&FORM_WITHOUT_NOTE.to_be_bytes());
    let mut memory = Memory::new(&bootstrap_config(), PIPE_FILL_BYTE);
    let mut host = disks[HOST].restart(&mut memory, &nodes[HOST]);
    start_on(&mut host, &mut disks[HOST]).unwrap();
    let (request, before) = (host.core.admission_request(0).unwrap(), nodes[HOST].core.admission_request(0).unwrap());
    assert_eq!((request, request.code_note), (before, &[][..]));

    // One of a later library is not read.
    let later = ADMISSION_REQUEST_FORM.checked_add(1).unwrap();
    disks[HOST].bytes_mut(RecordKind::AdmissionRequest)[FORM_PLACE].copy_from_slice(&later.to_be_bytes());
    let mut memory = Memory::new(&bootstrap_config(), PIPE_FILL_BYTE);
    let refused = disks[HOST].try_restart(&mut memory, &nodes[HOST]);
    assert_eq!(refused.err(), Some(Status::RecordTooNew));
}

#[test]
fn a_note_is_replaced_until_the_code_is_used_and_erased_with_the_request() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, GROUP_STATE);
    let code_id = open_issued(&mut nodes, &mut disks);
    assert_eq!(nodes[HOST].core.set_code_note(code_id, OTHER_NOTE), Ok(()));
    let answer = message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement);
    assert_eq!(nodes[HOST].core.set_code_note(code_id, NOTE), Ok(()));
    // A note refused leaves the one kept before.
    let too_long = [NOTE_BYTE; MAX_CODE_NOTE_LENGTH + 1];
    assert_eq!(nodes[HOST].core.set_code_note(code_id, &too_long), Err(Status::InvalidArgument));
    assert_eq!(deliver_all(&mut nodes, &[answer]), []);
    until_request_written(&mut nodes, &mut disks);
    assert_eq!(nodes[HOST].core.set_code_note(code_id, OTHER_NOTE), Err(Status::InvalidArgument));
    assert_eq!(note_of(&nodes[HOST]), NOTE);

    settle_on(&mut nodes, &mut disks);
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    nodes[HOST].core.drop_admission_request(&number).unwrap();
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert!(!disks[HOST].holds(RecordKind::AdmissionRequest));
    let areas = &nodes[HOST].core.areas;
    assert!(areas.admission_requests[..areas.request_stride].iter().all(|byte| *byte == 0));
}

#[test]
fn a_note_is_kept_only_with_an_open_code_of_the_host() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, GROUP_STATE);
    assert_eq!(nodes[NEW].core.set_code_note(1, NOTE), Err(Status::WrongState));
    let (_, first) = issue(&mut nodes[HOST], None);
    let other = first.checked_add(1).unwrap();
    for unknown in [0, other] {
        assert_eq!(nodes[HOST].core.set_code_note(unknown, NOTE), Err(Status::InvalidArgument));
    }
    assert_eq!(nodes[HOST].core.set_code_note(first, NOTE), Ok(()));
    nodes[HOST].core.revoke_bootstrapping_code(START, first).unwrap();
    assert_eq!(nodes[HOST].core.set_code_note(first, NOTE), Err(Status::InvalidArgument));
    assert_eq!(closed_codes(&mut nodes[HOST]), [(first, CodeCloseReason::Revoked)]);

    // The next code in the place of that one begins without a note.
    open_issued(&mut nodes, &mut disks);
    until_request_written(&mut nodes, &mut disks);
    assert!(note_of(&nodes[HOST]).is_empty());
}
