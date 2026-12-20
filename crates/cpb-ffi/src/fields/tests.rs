// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `fields`, and the check that the tests of each structure the library
//! writes into the caller's memory share.

#![allow(unsafe_code, reason = "each test writes into a structure of its own through a pointer")]

use core::mem::MaybeUninit;

use crate::core_api::{KeyReferenceFields, TransferFields};

/// Bytes a structure of a test holds before the library writes into it.
const EARLIER_BYTES: [u8; 2] = [0x00, 0xFF];
/// A direction and a transfer number of the test.
const DIRECTION: u32 = 1;
const TRANSFER_NUMBER: u32 = 9;

/// The structure that `write` writes, and its bytes. Written over each of [`EARLIER_BYTES`], it
/// gives the same bytes, so that no byte is left from before; under Miri, reading the bytes also
/// finds any byte left uninitialized, such as the padding of a structure written whole.
pub(crate) fn written_whole<T>(write: impl Fn(*mut T)) -> (T, Vec<u8>) {
    let [first, second] = EARLIER_BYTES.map(|earlier| {
        let mut out = MaybeUninit::<T>::uninit();
        // SAFETY: a structure of the test, aligned and of its whole size; read as bytes and as a
        // value only once `write` wrote it.
        unsafe {
            out.as_mut_ptr().write_bytes(earlier, 1);
            write(out.as_mut_ptr());
            let bytes = core::slice::from_raw_parts(out.as_ptr().cast::<u8>(), size_of::<T>()).to_vec();
            (out.assume_init(), bytes)
        }
    });
    assert_eq!(first.1, second.1, "no byte is left from before");
    first
}

#[test]
fn a_structure_with_padding_is_written_with_zeros_in_its_padding() {
    let peer = KeyReferenceFields { length: u8::MAX, bytes: [u8::MAX; cpb::device::log::MAX_HASH_LENGTH] };
    let (fields, bytes) = written_whole(|out: *mut TransferFields| {
        // SAFETY: a structure of the test, aligned and of its whole size.
        unsafe {
            write_fields!(out, TransferFields { peer: peer, direction: DIRECTION, transfer_number: TRANSFER_NUMBER });
        }
    });
    assert_eq!((fields.peer.length, fields.direction, fields.transfer_number), (u8::MAX, DIRECTION, TRANSFER_NUMBER));
    let padding = size_of::<KeyReferenceFields>()..core::mem::offset_of!(TransferFields, direction);
    assert!(!padding.is_empty(), "a transfer has padding after its peer");
    assert!(bytes[padding].iter().all(|byte| *byte == 0));
}
