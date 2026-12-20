// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `peer_api`.

#![allow(unsafe_code, reason = "the library writes into a structure of the test through a pointer")]

use super::*;
use crate::fields::tests::written_whole;
use cpb::device::log::KeyReference;
use cpb::device::peers::{PeerLink, PeerMarks};

/// A key reference of the test.
const REFERENCE: [u8; 32] = [0x42; 32];
/// A transport address of the test.
const ADDRESS: &[u8] = b"udp 192.0.2.1:4000";
/// A display name of the test.
const NAME: &[u8] = b"kitchen";
/// A boot count of the test.
const BOOT_COUNT: u32 = 7;
/// A time of the test.
const WHEN: u64 = 12_345;
/// The addresses of the test's device.
const ADDRESSES: u32 = 2;

/// A device whose session the core holds, as the library writes it.
fn peer_fields(peer: &PeerState<'_>, struct_size: u32) -> PeerStateFields {
    // SAFETY: the check gives a structure of the test, aligned and of its whole size.
    written_whole(|out| unsafe { write_peer(out, peer, struct_size) }).0
}

#[test]
fn a_peer_is_given_field_for_field() {
    let state = PeerState {
        device: KeyReference::new(&REFERENCE).unwrap(),
        link: PeerLink { is_host: true, may_send_to: false, may_receive_from: true },
        marks: PeerMarks { suspended: false, key_revoked: true, key_copied: false },
        display_name: NAME,
        boot_count: BOOT_COUNT,
        last_received: WHEN,
        address_count: ADDRESSES,
    };
    let fields = peer_fields(&state, u32::MAX);
    assert_eq!(fields.struct_size, u32::MAX);
    assert_eq!(&fields.device.bytes[..REFERENCE.len()], REFERENCE);
    assert_eq!(usize::from(fields.device.length), REFERENCE.len());
    assert!(fields.is_host && !fields.may_send_to && fields.may_receive_from);
    assert!(!fields.suspended && fields.key_revoked && !fields.key_copied);
    assert_eq!((fields.display_name.bytes, fields.display_name.length), (NAME.as_ptr(), NAME.len()));
    assert_eq!((fields.boot_count, fields.last_received, fields.address_count), (BOOT_COUNT, WHEN, ADDRESSES));
    let unnamed = peer_fields(&PeerState { display_name: &[], ..state }, 0);
    assert!(unnamed.display_name.bytes.is_null());
}

#[test]
fn an_address_is_read_up_to_its_length() {
    let mut fields = TransportAddressFields { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] };
    fields.bytes[..ADDRESS.len()].copy_from_slice(ADDRESS);
    fields.length = u8::try_from(ADDRESS.len()).unwrap();
    assert_eq!(address_of(&fields).unwrap().as_bytes(), ADDRESS);
    fields.length = u8::try_from(MAX_TRANSPORT_ADDRESS_LENGTH + 1).unwrap();
    assert!(address_of(&fields).is_none());
}
